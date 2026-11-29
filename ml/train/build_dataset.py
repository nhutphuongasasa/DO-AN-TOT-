"""
build_dataset.py
Tạo dataset CSV từ PCAP đã tách theo nhóm.

Luồng:
  PCAP → tách flow (5-tuple) → với mỗi flow, chạy extract_flow_windows
       → ghép nhãn (tên nhóm từ thư mục) → ghi CSV.

Cách dùng:
  python build_dataset.py \
    --input captures/sorted_by_category \
    --output dataset.csv \
    --window-sizes 5,10,20 \
    --stride-mode same
"""

from __future__ import annotations

import argparse
import csv
import socket
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# Import module packet_window (cùng thư mục common/window/)
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "common" / "window"))
from packet_window import extract_flow_windows, PacketRecord  # noqa: E402

try:
    import dpkt
except ImportError:
    raise RuntimeError("Cần cài dpkt: pip install dpkt")


# ---------------------------------------------------------------------------
# Đọc PCAP và tách flow
# ---------------------------------------------------------------------------

def read_pcap_flows(path: Path) -> Dict[Tuple, List[PacketRecord]]:
    """
    Đọc PCAP, trả về dict: key = 5-tuple, value = list PacketRecord.
    5-tuple = (src_ip, dst_ip, src_port, dst_port, protocol).
    Hướng được chuẩn hóa: key luôn sắp xếp theo (ip nhỏ hơn, port nhỏ hơn)
    để gói 2 chiều của cùng một kết nối vào cùng một flow.
    """
    flows: Dict[Tuple, List[PacketRecord]] = defaultdict(list)

    with open(path, "rb") as f:
        try:
            pcap = dpkt.pcap.Reader(f)
        except Exception:
            f.seek(0)
            pcap = dpkt.pcapng.Reader(f)

        for ts, buf in pcap:
            try:
                eth = dpkt.ethernet.Ethernet(buf)
                ip = eth.data
                if not isinstance(ip, (dpkt.ip.IP, dpkt.ip6.IP6)):
                    continue

                if isinstance(ip, dpkt.ip.IP):
                    src_ip = socket.inet_ntoa(ip.src)
                    dst_ip = socket.inet_ntoa(ip.dst)
                else:
                    src_ip = socket.inet_ntop(socket.AF_INET6, ip.src)
                    dst_ip = socket.inet_ntop(socket.AF_INET6, ip.dst)

                src_port = dst_port = 0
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

                rec = PacketRecord(
                    timestamp=float(ts),
                    length=len(buf),
                    src_ip=str(src_ip),
                    dst_ip=str(dst_ip),
                    src_port=src_port,
                    dst_port=dst_port,
                    protocol=protocol,
                    tcp_flags=tcp_flags,
                )

                # Chuẩn hóa key để 2 chiều vào cùng flow
                a = (str(src_ip), int(src_port))
                b = (str(dst_ip), int(dst_port))
                if a <= b:
                    key = (str(src_ip), str(dst_ip), int(src_port), int(dst_port), protocol)
                else:
                    key = (str(dst_ip), str(src_ip), int(dst_port), int(src_port), protocol)

                flows[key].append(rec)

            except (dpkt.dpkt.NeedData, dpkt.dpkt.UnpackError, AttributeError):
                continue

    return flows


def detect_client_server(
    flow_key: Tuple,
    local_ip: Optional[str],
) -> Tuple[str, str]:
    """
    Xác định client_ip, server_ip cho một flow.
    - Nếu local_ip được cung cấp và có trong flow → client = local_ip.
    - Nếu không, dùng heuristic: port nhỏ hơn (thường là 443/80) là server.
    """
    src_ip, dst_ip, src_port, dst_port, _ = flow_key

    if local_ip is not None:
        if src_ip == local_ip:
            return src_ip, dst_ip
        if dst_ip == local_ip:
            return dst_ip, src_ip

    # Heuristic: port nhỏ hơn là server
    if src_port <= dst_port:
        return dst_ip, src_ip  # client = dst, server = src
    else:
        return src_ip, dst_ip  # client = src, server = dst


# ---------------------------------------------------------------------------
# Duyệt thư mục, tạo dataset
# ---------------------------------------------------------------------------

def build_dataset(
    input_dir: Path,
    output_path: Path,
    window_sizes: Tuple[int, ...],
    stride_mode: str,
    local_ip: Optional[str],
    min_flow_packets: int,
) -> None:
    rows: List[Dict[str, Any]] = []
    pcap_files = sorted(input_dir.glob("**/*.pcap"))

    if not pcap_files:
        raise RuntimeError(f"Không tìm thấy file .pcap trong {input_dir}")

    print(f"Tìm thấy {len(pcap_files)} file PCAP")

    for pcap_path in pcap_files:
        # Nhãn = tên thư mục cấp 1 (Generative_AI, Music, ...)
        label = pcap_path.parent.parent.name
        app = pcap_path.parent.name
        print(f"\n[{label}/{app}] {pcap_path.name}")

        flows = read_pcap_flows(pcap_path)
        print(f"  Số flow: {len(flows)}")

        kept = 0
        skipped_short = 0
        for flow_key, packets in flows.items():
            if len(packets) < max(min_flow_packets, max(window_sizes)):
                skipped_short += 1
                continue

            client_ip, server_ip = detect_client_server(flow_key, local_ip)
            flow_id = f"{label}/{app}/{pcap_path.stem}/{flow_key[0]}:{flow_key[2]}-{flow_key[1]}:{flow_key[3]}"

            for size in window_sizes:
                stride = size if stride_mode == "same" else 1
                try:
                    feature_rows = extract_flow_windows(
                        packets,
                        client_ip=client_ip,
                        server_ip=server_ip,
                        flow_id=flow_id,
                        window_sizes=(size,),
                        stride=stride,
                    )
                except ValueError:
                    continue

                for r in feature_rows:
                    r["label"] = label
                    r["app"] = app
                    rows.append(r)
                kept += 1

        print(f"  Flow giữ lại: {kept}, bỏ (quá ngắn): {skipped_short}")

    if not rows:
        raise RuntimeError("Không tạo được dòng nào. Kiểm tra dữ liệu và window size.")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = list(rows[0].keys())
    with output_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    print(f"\nĐã ghi {len(rows)} dòng → {output_path.resolve()}")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Tạo dataset CSV từ PCAP cho bài toán phân loại nhóm ứng dụng"
    )
    parser.add_argument(
        "--input", default="captures/sorted_by_category",
        help="Thư mục gốc chứa các nhóm (mỗi nhóm là 1 thư mục con)"
    )
    parser.add_argument(
        "--output", default="dataset.csv",
        help="Đường dẫn file CSV đầu ra"
    )
    parser.add_argument(
        "--window-sizes", default="5,10,20",
        help="Danh sách window size, cách nhau bởi dấu phẩy"
    )
    parser.add_argument(
        "--stride-mode", choices=["same", "one"], default="same",
        help="'same' = stride bằng window size (không chồng chéo); 'one' = stride 1"
    )
    parser.add_argument(
        "--local-ip", default=None,
        help="IP máy bạn lúc bắt gói (ví dụ 192.168.1.22). Nếu bỏ trống, dùng heuristic port."
    )
    parser.add_argument(
        "--min-flow-packets", type=int, default=10,
        help="Bỏ flow có ít hơn N gói"
    )
    args = parser.parse_args()

    sizes = tuple(int(x.strip()) for x in args.window_sizes.split(",") if x.strip())
    if not sizes:
        raise SystemExit("Cần ít nhất một window size")

    build_dataset(
        input_dir=Path(args.input),
        output_path=Path(args.output),
        window_sizes=sizes,
        stride_mode=args.stride_mode,
        local_ip=args.local_ip,
        min_flow_packets=args.min_flow_packets,
    )


if __name__ == "__main__":
    main()