import os
import time
import subprocess
import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F
from sklearn.mixture import GaussianMixture
from collections import defaultdict, Counter

# ================= CẤU HÌNH =================
INTERFACE = "any"
MODEL_DIR = "runs/supcon_balanced"
DATA_PATH = "features/dataset_balanced.npz"
N_PACKETS = 40
MIN_PACKETS = 20

# ================= ĐỊNH NGHĨA MẠNG =================
class Enc(nn.Module):
    def __init__(self):
        super().__init__()
        self.lstm1 = nn.LSTM(2, 128, batch_first=True, bidirectional=True)
        self.ln1 = nn.LayerNorm(256)
        self.lstm2 = nn.LSTM(256, 64, batch_first=True, bidirectional=True)
        self.ln2 = nn.LayerNorm(128)
        self.drop = nn.Dropout(0.1)
        self.fc = nn.Linear(128, 64)
    def forward(self, x):
        o,_ = self.lstm1(x); o = self.ln1(o)
        o,_ = self.lstm2(o); o = self.ln2(o)[:, -1, :]
        o = self.drop(o); return F.normalize(self.fc(o), dim=1)

# ================= MAIN =================
def main():
    print("🚀 Đang load model...")
    dev = "cuda" if torch.cuda.is_available() else "cpu"
    enc = Enc().to(dev)
    ckpt = torch.load(os.path.join(MODEL_DIR, "encoder.pt"), map_location=dev, weights_only=False)
    enc.load_state_dict(ckpt["state"])
    classes = ckpt["classes"]
    enc.eval()

    d = np.load(DATA_PATH, allow_pickle=True)
    etr = np.load(os.path.join(MODEL_DIR, "emb_train.npy"))
    ytr = np.array([classes.index(c) for c in d["y_train"]])
    cent = np.stack([etr[ytr == k].mean(0) for k in range(len(classes))])
    cent /= np.linalg.norm(cent, axis=1, keepdims=True) + 1e-12
    cstr = etr @ cent.T
    gm = GaussianMixture(n_components=len(classes), covariance_type="full", random_state=42)
    gm.fit(cstr)
    clus_tr = gm.predict(cstr)
    cluster_label = {c: Counter(ytr[clus_tr == c]).most_common(1)[0][0] for c in range(len(classes))}

    print(f"📡 Đang bắt gói tin trên interface: {INTERFACE}")
    print("⌨️  Nhấn Ctrl+C để dừng.\n")

    cmd = ["tshark", "-i", INTERFACE, "-T", "fields",
           "-e", "frame.time_relative", "-e", "frame.len",
           "-e", "ip.src", "-e", "ip.dst",
           "-e", "tcp.stream", "-e", "udp.stream"]
    
    process = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True, bufsize=1)
    
    flows = defaultdict(list)
    
    try:
        for line in process.stdout:
            parts = line.strip().split("\t")
            if len(parts) < 6: continue
            
            t_str, len_str, src, dst, tcp_stream, udp_stream = parts
            
            if tcp_stream:
                proto = "tcp"
                sid = tcp_stream
            elif udp_stream:
                proto = "udp"
                sid = udp_stream
            else:
                continue
            
            try:
                t = float(t_str)
                L = int(len_str)
            except ValueError:
                continue
            
            key = (proto, sid)
            flows[key].append((t, L, src))
            
            # Nếu flow đủ 40 gói, xử lý ngay
            if len(flows[key]) >= N_PACKETS:
                ts = np.array([p[0] for p in flows[key][:N_PACKETS]])
                sizes = np.array([p[1] for p in flows[key][:N_PACKETS]], dtype=np.float32)
                srcs = [p[2] for p in flows[key][:N_PACKETS]]
                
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
                
                with torch.no_grad():
                    x = torch.tensor(feat).unsqueeze(0).to(dev)
                    emb = enc(x).cpu().numpy()
                cos_sim = emb @ cent.T
                cluster_idx = gm.predict(cos_sim)[0]
                pred_label = classes[cluster_label[cluster_idx]]
                
                # CHỈ IN NẾU LÀ APP (KHÔNG PHẢI BACKGROUND)
                if pred_label != "background":
                    print(f"\033[92m[REAL-TIME] Flow {proto}_{sid} -> {pred_label}\033[0m")
                # Các flow background bị ẩn đi (không in)
                
                del flows[key]
    
    except KeyboardInterrupt:
        print("\n🛑 Đã dừng capture.")
    finally:
        process.terminate()

if __name__ == "__main__":
    main()