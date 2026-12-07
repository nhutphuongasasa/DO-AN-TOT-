# src/pipeline/feature_extractor.py
import subprocess
import numpy as np
from .config import N_PACKETS, MIN_PACKETS

def parse_pcap(path):
    out = subprocess.run(
        ["tshark", "-r", path, "-T", "fields",
         "-e", "frame.time_relative", "-e", "frame.len",
         "-e", "ip.src", "-e", "ip.dst"],
        capture_output=True, text=True).stdout
    ts, sizes, srcs = [], [], []
    for line in out.splitlines():
        p = line.split("\t")
        if len(p) < 4: continue
        try:
            t = float(p[0]); L = int(p[1])
        except ValueError: continue
        ts.append(t); sizes.append(L); srcs.append(p[2])
    if not ts: return None, None
    client_ip = srcs[0]
    t0 = ts[0]
    sizes = np.array([L if s == client_ip else -L for s, L in zip(srcs, sizes)], dtype=np.float32)
    return np.array(ts) - t0, sizes

def to_feature(ts, sizes):
    n = len(ts)
    if n < MIN_PACKETS: return None
    N = MIN_PACKETS if n < N_PACKETS else N_PACKETS
    ts, sizes = ts[:N], sizes[:N]
    dt = np.diff(np.concatenate([[0.0], ts]))
    feat = np.stack([dt, sizes], axis=1).astype(np.float32)
    if feat.shape[0] < N_PACKETS:
        mean_row = feat.mean(axis=0, keepdims=True)
        pad = np.repeat(mean_row, N_PACKETS - feat.shape[0], axis=0)
        feat = np.vstack([feat, pad])
    return feat