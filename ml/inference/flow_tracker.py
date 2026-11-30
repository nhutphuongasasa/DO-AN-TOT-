"""
flow_tracker.py — Layer 2: Gom packet theo flow, giữ window 20 gói.
"""
from __future__ import annotations
from collections import defaultdict
from typing import Dict, List, Tuple

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "common" / "window"))
from packet_window import PacketRecord  # noqa: E402

WINDOW_SIZE = 20
STRIDE = 50  # sau mỗi predict, bỏ 10 gói cũ


def flow_key(rec: PacketRecord) -> Tuple:
    """5-tuple chuẩn hóa 2 chiều."""
    a = (rec.src_ip, rec.src_port or 0)
    b = (rec.dst_ip, rec.dst_port or 0)
    if a <= b:
        return (rec.src_ip, rec.dst_ip, rec.src_port or 0, rec.dst_port or 0, rec.protocol)
    return (rec.dst_ip, rec.src_ip, rec.dst_port or 0, rec.src_port or 0, rec.protocol)


def detect_client_server(key: Tuple) -> Tuple[str, str]:
    src_ip, dst_ip, src_port, dst_port, _ = key
    if src_port <= dst_port:
        return dst_ip, src_ip
    return src_ip, dst_ip


class FlowTracker:
    def __init__(self, window_size: int = WINDOW_SIZE, stride: int = STRIDE):
        self.window_size = window_size
        self.stride = stride
        self.buffers: Dict[Tuple, List[PacketRecord]] = defaultdict(list)
        self.meta: Dict[Tuple, Tuple[str, str]] = {}

    def add(self, rec: PacketRecord):
        """Thêm packet, trả về (key, window, client_ip, server_ip) nếu đủ window."""
        key = flow_key(rec)
        if key not in self.meta:
            self.meta[key] = detect_client_server(key)
        self.buffers[key].append(rec)
        if len(self.buffers[key]) >= self.window_size:
            window = self.buffers[key][:self.window_size]
            client, server = self.meta[key]
            # Sliding
            self.buffers[key] = self.buffers[key][self.stride:]
            return key, window, client, server
        return None
