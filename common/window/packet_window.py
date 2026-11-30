"""
packet_window.py
Windowing + temporal feature extraction inspired by HiGAI-Net
(arXiv:2611.22373v1, Sections IV-A, IV-B and VI-C).

Important:
- This module implements the published window sizes and temporal features.
- The paper does not publish the complete list/formulas of all 42 baseline
  features, nor the exact stride/overlap. Therefore this module exposes stride
  as a parameter and implements the baseline statistics explicitly documented.
- Direction convention: client -> server is UL; server -> client is DL.
- Packet size uses original wire length when available (wirelen/orig_len),
  otherwise captured length. This matters for payload-truncated PCAPs.
- No packet payload is read or retained.
- Non-IP packets (ARP, ICMPv6 ND, MDNS, IGMP, etc.) are skipped silently.
- PCAP reading uses dpkt (not Scapy) to avoid link-layer type issues.
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import socket
import statistics
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Tuple

PAPER_WINDOW_SIZES = (1, 2, 5, 10, 20, 30, 45, 60, 90)
EPSILON = 1e-9
LARGE_PACKET_THRESHOLD = 1200


@dataclass(frozen=True)
class PacketRecord:
    timestamp: float
    length: int
    src_ip: str
    dst_ip: str
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: str = "OTHER"
    tcp_flags: Optional[int] = None


def _get(obj: Any, *names: str, default: Any = None) -> Any:
    for name in names:
        if isinstance(obj, Mapping) and name in obj:
            return obj[name]
        if hasattr(obj, name):
            return getattr(obj, name)
    return default


def packet_to_record(packet: Any) -> Optional[PacketRecord]:
    """
    Convert a dict/object with timestamp, length, src_ip, dst_ip, ... to PacketRecord.
    Returns None for non-IP packets.
    Payload bytes are never accessed.
    """
    if isinstance(packet, PacketRecord):
        return packet

    timestamp = _get(packet, "timestamp", "time")
    src_ip = _get(packet, "src_ip")
    dst_ip = _get(packet, "dst_ip")
    if timestamp is None or src_ip is None or dst_ip is None:
        return None

    length = _get(packet, "wirelen", "orig_len", "length", "packet_length")
    if length is None:
        length = _get(packet, "captured_length", "cap_len", default=0)

    return PacketRecord(
        timestamp=float(timestamp),
        length=max(0, int(length)),
        src_ip=str(src_ip),
        dst_ip=str(dst_ip),
        src_port=_get(packet, "src_port"),
        dst_port=_get(packet, "dst_port"),
        protocol=str(_get(packet, "protocol", default="OTHER")).upper(),
        tcp_flags=_get(packet, "tcp_flags"),
    )


def read_pcap_dpkt(path: Path) -> List[PacketRecord]:
    """
    Read PCAP/PCAPNG using dpkt. Returns a list of PacketRecord.
    Non-IP packets (ARP, ICMPv6 ND, MDNS, IGMP, ...) are skipped.
    """
    try:
        import dpkt
    except ImportError as exc:
        raise RuntimeError(
            "Reading PCAP requires dpkt. Install with: "
            ".venv/bin/python -m pip install dpkt"
        ) from exc

    records: List[PacketRecord] = []
    with open(path, "rb") as f:
        try:
            pcap = dpkt.pcap.Reader(f)
        except Exception:
            # Try pcapng if pcap fails
            f.seek(0)
            pcap = dpkt.pcapng.Reader(f)

        for ts, buf in pcap:
            try:
                eth = dpkt.ethernet.Ethernet(buf)
                ip = eth.data
                if not isinstance(ip, (dpkt.ip.IP, dpkt.ip6.IP6)):
                    continue

                src_ip = socket.inet_ntoa(ip.src) if isinstance(ip, dpkt.ip.IP) else socket.inet_ntop(socket.AF_INET6, ip.src)
                dst_ip = socket.inet_ntoa(ip.dst) if isinstance(ip, dpkt.ip.IP) else socket.inet_ntop(socket.AF_INET6, ip.dst)

                src_port = dst_port = None
                protocol = "OTHER"
                tcp_flags = None

                if isinstance(ip.data, dpkt.tcp.TCP):
                    src_port = ip.data.sport
                    dst_port = ip.data.dport
                    protocol = "TCP"
                    tcp_flags = ip.data.flags
                elif isinstance(ip.data, dpkt.udp.UDP):
                    src_port = ip.data.sport
                    dst_port = ip.data.dport
                    protocol = "UDP"

                ip_len = ip.len if isinstance(ip, dpkt.ip.IP) else len(ip.data) + 40
                records.append(PacketRecord(
                    timestamp=float(ts),
                    length=ip_len,
                    src_ip=str(src_ip),
                    dst_ip=str(dst_ip),
                    src_port=src_port,
                    dst_port=dst_port,
                    protocol=protocol,
                    tcp_flags=tcp_flags,
                ))
            except (dpkt.dpkt.NeedData, dpkt.dpkt.UnpackError, AttributeError):
                continue

    return records


def _safe_ratio(numerator: float, denominator: float) -> float:
    return float(numerator) / (float(denominator) + EPSILON)


def _mean(values: Sequence[float]) -> float:
    return float(statistics.fmean(values)) if values else 0.0


def _std(values: Sequence[float]) -> float:
    return float(statistics.pstdev(values)) if len(values) >= 2 else 0.0


def _skew(values: Sequence[float]) -> float:
    if len(values) < 3:
        return 0.0
    mu = _mean(values)
    sigma = _std(values)
    if sigma <= EPSILON:
        return 0.0
    return _mean([((x - mu) / sigma) ** 3 for x in values])


def _kurtosis_excess(values: Sequence[float]) -> float:
    if len(values) < 4:
        return 0.0
    mu = _mean(values)
    sigma = _std(values)
    if sigma <= EPSILON:
        return 0.0
    return _mean([((x - mu) / sigma) ** 4 for x in values]) - 3.0


def _iat_values(records: Sequence[PacketRecord]) -> List[float]:
    return [
        max(0.0, records[i].timestamp - records[i - 1].timestamp)
        for i in range(1, len(records))
    ]


def _cv(values: Sequence[float]) -> float:
    mu = _mean(values)
    if not values or abs(mu) <= EPSILON:
        return 0.0
    return _std(values) / (mu + EPSILON)


def _directional_totals(
    records: Sequence[PacketRecord], client_ip: str, server_ip: str
) -> Tuple[int, int, int, int, List[int], List[int]]:
    ul_bytes = dl_bytes = ul_packets = dl_packets = 0
    ul_lengths: List[int] = []
    dl_lengths: List[int] = []

    for p in records:
        if p.src_ip == client_ip and p.dst_ip == server_ip:
            ul_bytes += p.length
            ul_packets += 1
            ul_lengths.append(p.length)
        elif p.src_ip == server_ip and p.dst_ip == client_ip:
            dl_bytes += p.length
            dl_packets += 1
            dl_lengths.append(p.length)

    return ul_bytes, dl_bytes, ul_packets, dl_packets, ul_lengths, dl_lengths


def _ratio_for_subset(
    records: Sequence[PacketRecord], client_ip: str, server_ip: str,
    fallback_ratio: float
) -> float:
    ul_b, dl_b, _, _, _, _ = _directional_totals(records, client_ip, server_ip)
    if not records:
        return fallback_ratio
    return _safe_ratio(dl_b, ul_b)


def extract_window_features(
    packets: Sequence[Any],
    *,
    client_ip: str,
    server_ip: str,
    window_id: int = 0,
    flow_id: Optional[str] = None,
    window_size: Optional[int] = None,
) -> Dict[str, Any]:
    """Extract documented baseline statistics and HiGAI-Net temporal features."""
    records = []
    for p in packets:
        rec = packet_to_record(p)
        if rec is not None:
            records.append(rec)
    records.sort(key=lambda p: p.timestamp)
    if not records:
        raise ValueError("Cannot extract features from an empty window (no IP packets).")

    lengths = [float(p.length) for p in records]
    iats = _iat_values(records)
    ul_b, dl_b, ul_p, dl_p, ul_lengths, dl_lengths = _directional_totals(
        records, client_ip, server_ip
    )
    total_b = ul_b + dl_b
    total_p = ul_p + dl_p
    overall_ratio = _safe_ratio(dl_b, ul_b)
    dl_fraction = _safe_ratio(dl_b, total_b)
    lpr = sum(1 for x in lengths if x > LARGE_PACKET_THRESHOLD) / len(lengths)
    iat_cv = _cv(iats)

    quarters: List[List[PacketRecord]] = [[], [], [], []]
    n_packets = len(records)
    for index, record in enumerate(records):
        if n_packets < 4:
            quarter_index = index % 4
        else:
            quarter_index = min(3, (index * 4) // n_packets)
        quarters[quarter_index].append(record)
    quarter_ratios = [
        _ratio_for_subset(q, client_ip, server_ip, overall_ratio)
        for q in quarters
    ]

    split = len(records) // 2
    halves = [records[:split], records[split:]]
    half_ratios = [
        _ratio_for_subset(h, client_ip, server_ip, overall_ratio)
        for h in halves
    ]

    half_iats: List[List[float]] = []
    for half in halves:
        half_iats.append(_iat_values(half))

    duration = max(0.0, records[-1].timestamp - records[0].timestamp)

    burst_gap_threshold = 1.0
    burst_onsets = [
        i for i, gap in enumerate(iats, start=1)
        if gap >= burst_gap_threshold
    ]
    burst_count = 1 + len(burst_onsets)
    burst_onset_rate = _safe_ratio(len(burst_onsets), max(duration, EPSILON))

    features: Dict[str, Any] = {
        "flow_id": flow_id or "",
        "window_id": int(window_id),
        "window_size": int(window_size if window_size is not None else len(records)),
        "packet_count": len(records),

        "pkt_size_mean": _mean(lengths),
        "pkt_size_std": _std(lengths),
        "pkt_size_min": min(lengths),
        "pkt_size_max": max(lengths),
        "pkt_size_skew": _skew(lengths),
        "pkt_size_kurtosis_excess": _kurtosis_excess(lengths),
        "iat_mean": _mean(iats),
        "iat_std": _std(iats),
        "iat_min": min(iats) if iats else 0.0,
        "iat_max": max(iats) if iats else 0.0,
        "iat_cv": iat_cv,

        "ul_bytes": ul_b,
        "dl_bytes": dl_b,
        "total_bytes": total_b,
        "ul_packets": ul_p,
        "dl_packets": dl_p,
        "total_packets_directional": total_p,
        "dl_ul_byte_ratio": overall_ratio,
        "dl_byte_fraction": dl_fraction,
        "ul_byte_fraction": _safe_ratio(ul_b, total_b),
        "dl_ul_packet_ratio": _safe_ratio(dl_p, ul_p),
        "large_packet_ratio_gt_1200": lpr,
        "flow_duration": duration,

        "burst_count": burst_count,
        "burst_onset_count": len(burst_onsets),
        "burst_onset_rate": burst_onset_rate,
        "burst_gap_threshold_seconds": burst_gap_threshold,

        "quarter_ratio_1": quarter_ratios[0],
        "quarter_ratio_2": quarter_ratios[1],
        "quarter_ratio_3": quarter_ratios[2],
        "quarter_ratio_4": quarter_ratios[3],
        "half_ratio_1": half_ratios[0],
        "half_ratio_2": half_ratios[1],
        "delta_R": half_ratios[1] - half_ratios[0],
        "streaming_index": (lpr + dl_fraction + (1.0 - iat_cv)) / 3.0,
        "half_1_iat_cv": _cv(half_iats[0]),
        "half_2_iat_cv": _cv(half_iats[1]),
    }

    return features


def iter_sliding_windows(
    packets: Iterable[Any],
    *,
    window_sizes: Sequence[int] = PAPER_WINDOW_SIZES,
    stride: int = 1,
    include_partial: bool = False,
) -> Iterator[Tuple[int, int, List[PacketRecord]]]:
    if stride < 1:
        raise ValueError("stride must be >= 1")
    normalized = []
    for p in packets:
        rec = packet_to_record(p)
        if rec is not None:
            normalized.append(rec)
    normalized.sort(key=lambda p: p.timestamp)

    for size in window_sizes:
        if int(size) < 1:
            raise ValueError(f"Invalid window size: {size}")
        size = int(size)
        window_id = 0
        for start in range(0, len(normalized), stride):
            chunk = normalized[start:start + size]
            if len(chunk) == size:
                yield size, window_id, chunk
                window_id += 1
            elif include_partial and chunk:
                yield size, window_id, chunk
                window_id += 1
                break
            else:
                break


def extract_flow_windows(
    packets: Iterable[Any],
    *,
    client_ip: str,
    server_ip: str,
    flow_id: Optional[str] = None,
    window_sizes: Sequence[int] = PAPER_WINDOW_SIZES,
    stride: int = 1,
    include_partial: bool = False,
) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for size, window_id, chunk in iter_sliding_windows(
        packets,
        window_sizes=window_sizes,
        stride=stride,
        include_partial=include_partial,
    ):
        rows.append(
            extract_window_features(
                chunk,
                client_ip=client_ip,
                server_ip=server_ip,
                window_id=window_id,
                flow_id=flow_id,
                window_size=size,
            )
        )
    return rows


def read_jsonl_packets(path: Path) -> List[Dict[str, Any]]:
    records = []
    with path.open("r", encoding="utf-8") as f:
        for line_no, line in enumerate(f, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON on line {line_no}: {exc}") from exc
    return records


def write_csv(rows: Sequence[Mapping[str, Any]], output_path: Path) -> None:
    if not rows:
        raise ValueError("No windows were produced; check packet count and window size.")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = list(rows[0].keys())
    with output_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="HiGAI-Net-style packet window and temporal feature extraction"
    )
    parser.add_argument("--pcap", required=True, help="Input PCAP/PCAPNG file")
    parser.add_argument("--client-ip", required=True, help="Client/device IP (UL source)")
    parser.add_argument("--server-ip", required=True, help="Server IP (DL source)")
    parser.add_argument("--flow-id", default="", help="Optional flow identifier")
    parser.add_argument("--output", default="window_features.csv", help="Output CSV")
    parser.add_argument(
        "--window-sizes",
        default="1,2,5,10,20,30,45,60,90",
        help="Comma-separated packet window sizes",
    )
    parser.add_argument(
        "--stride", type=int, default=1,
        help="Sliding stride in packets (paper does not specify; default 1)",
    )
    parser.add_argument(
        "--include-partial", action="store_true",
        help="Include a final incomplete window",
    )
    args = parser.parse_args()

    pcap_path = Path(args.pcap)
    packets = read_pcap_dpkt(pcap_path)
    sizes = tuple(int(x.strip()) for x in args.window_sizes.split(",") if x.strip())
    rows = extract_flow_windows(
        packets,
        client_ip=args.client_ip,
        server_ip=args.server_ip,
        flow_id=args.flow_id,
        window_sizes=sizes,
        stride=args.stride,
        include_partial=args.include_partial,
    )
    output = Path(args.output)
    write_csv(rows, output)
    print(f"PCAP packets read : {len(packets)}")
    print(f"Window sizes      : {sizes}")
    print(f"Stride            : {args.stride} packet(s)")
    print(f"Feature rows      : {len(rows)}")
    print(f"Output            : {output.resolve()}")


if __name__ == "__main__":
    main()