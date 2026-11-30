from __future__ import annotations
import socket
from pathlib import Path
from typing import Iterator, Optional
import dpkt
import sys
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "common" / "window"))
from packet_window import PacketRecord, read_pcap_dpkt  # noqa

def packet_from_raw(buf: bytes, ts: float) -> Optional[PacketRecord]:
    try:
        eth = dpkt.ethernet.Ethernet(buf)
        ip = eth.data
        if not isinstance(ip, (dpkt.ip.IP, dpkt.ip6.IP6)):
            return None
        if isinstance(ip, dpkt.ip.IP):
            src = socket.inet_ntoa(ip.src); dst = socket.inet_ntoa(ip.dst)
            ip_len = ip.len
        else:
            src = socket.inet_ntop(socket.AF_INET6, ip.src)
            dst = socket.inet_ntop(socket.AF_INET6, ip.dst)
            ip_len = len(ip.data) + 40
        sport = dport = 0
        proto = "OTHER"; tcp_flags = None
        if isinstance(ip.data, dpkt.tcp.TCP):
            sport = ip.data.sport; dport = ip.data.dport
            proto = "TCP"; tcp_flags = ip.data.flags
        elif isinstance(ip.data, dpkt.udp.UDP):
            sport = ip.data.sport; dport = ip.data.dport
            proto = "UDP"
        return PacketRecord(timestamp=ts, length=ip_len, src_ip=src, dst_ip=dst,
                            src_port=sport, dst_port=dport, protocol=proto, tcp_flags=tcp_flags)
    except Exception:
        return None

def iter_live(iface: str = "wlan0") -> Iterator[PacketRecord]:
    import pcapy
    cap = pcapy.open_live(iface, 65536, True, 100)
    print(f"🎥 Live capture trên {iface}")
    while True:
        header, buf = cap.next()
        if header is None: continue
        sec, usec = header.getts()
        rec = packet_from_raw(buf, sec + usec/1e6)
        if rec: yield rec

def iter_replay(pcap_path: str) -> Iterator[PacketRecord]:
    print(f"📂 Replay từ: {pcap_path}")
    for rec in read_pcap_dpkt(Path(pcap_path)):
        yield rec
