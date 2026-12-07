import os
import subprocess
import time
import numpy as np
import torch
from collections import defaultdict
from .inference import InferenceEngine
from .config import N_PACKETS, MIN_PACKETS

class RealtimeSimulator:
    def __init__(self, pcap_file, engine):
        self.pcap_file = pcap_file
        self.engine = engine
        self.flows = defaultdict(list)
        self.start_time = None
        
    def process_flow(self, flow_key, packets):
        """Xử lý flow khi đủ gói tin"""
        if len(packets) < MIN_PACKETS:
            return
        
        # Lấy tối đa 40 gói
        packets = packets[:N_PACKETS]
        ts = np.array([p[0] for p in packets])
        sizes = np.array([p[1] for p in packets], dtype=np.float32)
        srcs = [p[2] for p in packets]
        
        client_ip = srcs[0]
        t0 = ts[0]
        sizes = np.array([L if s == client_ip else -L for s, L in zip(srcs, sizes)], dtype=np.float32)
        ts = ts - t0
        dt = np.diff(np.concatenate([[0.0], ts]))
        feat = np.stack([dt, sizes], axis=1).astype(np.float32)
        
        if feat.shape[0] < N_PACKETS:
            mean_row = feat.mean(axis=0, keepdims=True)
            pad = np.repeat(mean_row, N_PACKETS - feat.shape[0], axis=0)
            feat = np.vstack([feat, pad])
        
        # Dự đoán
        pred_label, ll_score, confidence = self.engine.predict(feat)
        
        # In kết quả
        elapsed = time.time() - self.start_time if self.start_time else 0
        print(f"[{elapsed:6.2f}s] Flow {flow_key[1]}:{flow_key[2]} -> {pred_label} "
              f"(Conf: {confidence}, LL: {ll_score:.2f})")
    
    def run(self):
        print(f"🎬 Bắt đầu mô phỏng real-time từ file: {self.pcap_file}")
        print("   (Mỗi flow sẽ được xử lý ngay khi đủ 40 gói tin)\n")
        
        self.start_time = time.time()
        
        # Dùng tshark để đọc từng gói tin (streaming)
        cmd = [
            "tshark", "-r", self.pcap_file, "-T", "fields",
            "-e", "frame.time_relative", "-e", "frame.len",
            "-e", "ip.src", "-e", "ip.dst",
            "-e", "tcp.stream", "-e", "udp.stream",
            "-e", "tcp.srcport", "-e", "tcp.dstport"
        ]
        
        process = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True, bufsize=1)
        
        for line in process.stdout:
            parts = line.strip().split("\t")
            if len(parts) < 8: continue
            
            t_str, len_str, src, dst, tcp_stream, udp_stream, tcp_sport, tcp_dport = parts
            
            # Xác định flow key
            if tcp_stream:
                proto = "tcp"
                sid = tcp_stream
                sport, dport = tcp_sport, tcp_dport
            elif udp_stream:
                proto = "udp"
                sid = udp_stream
                sport, dport = "", ""
            else:
                continue
            
            try:
                t = float(t_str)
                L = int(len_str)
            except ValueError:
                continue
            
            flow_key = (proto, sid, sport, dport)
            self.flows[flow_key].append((t, L, src))
            
            # Khi đủ 40 gói, xử lý ngay
            if len(self.flows[flow_key]) >= N_PACKETS:
                self.process_flow(flow_key, self.flows[flow_key])
                del self.flows[flow_key]  # Xóa để giải phóng bộ nhớ
        
        process.wait()
        print(f"\n✅ Đã xử lý xong toàn bộ file.")

def main():
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True, help="File pcap đầu vào")
    args = parser.parse_args()
    
    print("🚀 Đang load model...")
    engine = InferenceEngine()
    
    sim = RealtimeSimulator(args.input, engine)
    sim.run()

if __name__ == "__main__":
    main()