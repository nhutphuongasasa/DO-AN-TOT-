#!/usr/bin/env python3
"""pipeline.py — theo Choi et al. arXiv:2508.03891v3
Bài toán: 6 category + background (7 class).
N thích ứng: flow 20-39 gói -> N=20 (pad trung bình); flow >=40 gói -> N=40.
Subcommands: build | train-softmax | train-supcon | gmm | sweep
"""
import argparse, os, subprocess, json, glob
import numpy as np

# --- CẬP NHẬT DANH SÁCH APP CHO PHÙ HỢP VỚI DỮ LIỆU CỦA BẠN ---
APP_TO_CATEGORY = {
    # AI Chatbot
    "chatgpt": "ai_chatbot", "claude": "ai_chatbot", "gemini": "ai_chatbot",
    # Social Media
    "facebook": "social_media", "instagram": "social_media", "reels": "social_media",
    # Short Video
    "tiktok": "short_video",
    # Video Streaming
    "youtube": "video_streaming", "twitch": "video_streaming",
    # Video Conference
    "meet": "video_conference", "zoom": "video_conference",
    # Messaging (THÊM MỚI)
    "telegram": "messaging", "zalo": "messaging",
    # Background/Noise
    "background": "background",
}

def app_from_path(p):
    # Lấy tên thư mục cha (app, background, noise, unknown)
    parent_dir = os.path.basename(os.path.dirname(p))
    if parent_dir in ["background", "noise", "unknown"]:
        return "background"
    
    # Lấy tên app từ tên file pcap
    b = os.path.basename(p)
    sess = b.split("__")[0]
    return sess.split("_")[0]

def label_from_path(p):
    return APP_TO_CATEGORY.get(app_from_path(p), "background")

def session_from_path(p):
    b = os.path.basename(p)
    return b.split("__")[0] if "__" in b else b

# ---------------- build ----------------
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
        except ValueError:
            continue
        ts.append(t); sizes.append(L); srcs.append(p[2])
    if not ts: return None, None
    client_ip = srcs[0]
    t0 = ts[0]
    sizes = np.array([L if s == client_ip else -L
                      for s, L in zip(srcs, sizes)], dtype=np.float32)
    return np.array(ts) - t0, sizes

def to_feature(ts, sizes):
    """Flow 20-39 gói -> N=20; flow >=40 gói -> N=40. Pad trung bình về 40x2."""
    n = len(ts)
    if n < 20:
        return None
    N = 20 if n < 40 else 40
    ts, sizes = ts[:N], sizes[:N]
    dt = np.diff(np.concatenate([[0.0], ts]))
    feat = np.stack([dt, sizes], axis=1).astype(np.float32)
    if feat.shape[0] < 40:
        mean_row = feat.mean(axis=0, keepdims=True)
        pad = np.repeat(mean_row, 40 - feat.shape[0], axis=0)
        feat = np.vstack([feat, pad])
    return feat  # luôn (40,2)

def cmd_build(args):
    # Quét cả app và background/noise/unknown
    files = glob.glob(os.path.join(args.sni, "app", "*.pcap")) + \
            glob.glob(os.path.join(args.sni, "background", "*.pcap")) + \
            glob.glob(os.path.join(args.sni, "noise", "*.pcap")) + \
            glob.glob(os.path.join(args.sni, "unknown", "*.pcap"))
    X, y, sess, src = [], [], [], []
    for i, f in enumerate(files):
        ts, sizes = parse_pcap(f)
        if ts is None: continue
        feat = to_feature(ts, sizes)
        if feat is None: continue
        X.append(feat); y.append(label_from_path(f))
        sess.append(session_from_path(f)); src.append(f)
        if (i+1) % 200 == 0:
            print(f"  {i+1}/{len(files)} files, {len(X)} mẫu")
    X = np.stack(X); y = np.array(y); sess = np.array(sess); src = np.array(src)

    from collections import defaultdict, Counter
    sess_by_cat = defaultdict(set)
    for s, lab in zip(sess, y):
        sess_by_cat[lab].add(s)
    rng = np.random.default_rng(42)
    test_sess = set()
    for cat, ss in sess_by_cat.items():
        ss = sorted(ss); rng.shuffle(ss)
        n_sess = max(1, int(0.2 * len(ss)))
        chosen = list(ss[:n_sess])
        # đảm bảo test >= 5 flow cho class này
        def count_test(ch):
            return sum(1 for s, lab in zip(sess, y) if s in ch and lab == cat)
        extra = n_sess
        while count_test(chosen) < 5 and extra < len(ss):
            chosen.append(ss[extra]); extra += 1
        test_sess.update(chosen)
    mask_test = np.array([s in test_sess for s in sess])

    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    np.savez_compressed(args.out,
        X_train=X[~mask_test], y_train=y[~mask_test], src_train=src[~mask_test],
        X_test=X[mask_test],  y_test=y[mask_test],  src_test=src[mask_test],
        session_train=sess[~mask_test], session_test=sess[mask_test])
    print(f"Saved {args.out}: train={len(y[~mask_test])}, test={len(y[mask_test])}")
    print("train:", dict(Counter(y[~mask_test])))
    print("test :", dict(Counter(y[mask_test])))

# ---------------- train-softmax ----------------
def cmd_train_softmax(args):
    import torch, torch.nn as nn
    from torch.utils.data import TensorDataset, DataLoader
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.metrics import f1_score, accuracy_score, confusion_matrix
    from sklearn.utils.class_weight import compute_class_weight
    d = np.load(args.data, allow_pickle=True)
    Xtr, ytr, Xte, yte = d["X_train"], d["y_train"], d["X_test"], d["y_test"]
    classes = sorted(set(ytr) | set(yte))
    c2i = {c:i for i,c in enumerate(classes)}
    ytr_i = np.array([c2i[c] for c in ytr]); yte_i = np.array([c2i[c] for c in yte])
    os.makedirs(args.out, exist_ok=True)
    if args.model == "rf":
        Xtr_f = Xtr.reshape(len(Xtr), -1); Xte_f = Xte.reshape(len(Xte), -1)
        clf = RandomForestClassifier(n_estimators=200, random_state=42, n_jobs=-1,
                                     class_weight="balanced")
        clf.fit(Xtr_f, ytr_i); pred = clf.predict(Xte_f)
    else:
        tr = TensorDataset(torch.tensor(Xtr), torch.tensor(ytr_i))
        te = TensorDataset(torch.tensor(Xte), torch.tensor(yte_i))
        trl = DataLoader(tr, batch_size=128, shuffle=True)
        tel = DataLoader(te, batch_size=256)
        class Net(nn.Module):
            def __init__(self, n):
                super().__init__()
                self.lstm1 = nn.LSTM(2, 128, batch_first=True, bidirectional=True)
                self.ln1 = nn.LayerNorm(256)
                self.lstm2 = nn.LSTM(256, 64, batch_first=True, bidirectional=True)
                self.ln2 = nn.LayerNorm(128)
                self.drop = nn.Dropout(0.1)
                self.fc1 = nn.Linear(128, 64); self.act = nn.GELU()
                self.fc2 = nn.Linear(64, n)
            def forward(self, x):
                o,_ = self.lstm1(x); o = self.ln1(o)
                o,_ = self.lstm2(o); o = self.ln2(o)[:, -1, :]
                o = self.drop(o); o = self.act(self.fc1(o))
                return self.fc2(o)
        dev = "cuda" if torch.cuda.is_available() else "cpu"
        net = Net(len(classes)).to(dev)
        opt = torch.optim.Adam(net.parameters(), lr=1e-3)
        cw = compute_class_weight("balanced", classes=np.unique(ytr_i), y=ytr_i)
        cw_t = torch.tensor(cw, dtype=torch.float32).to(dev)
        lossf = nn.CrossEntropyLoss(weight=cw_t)
        for ep in range(args.epochs):
            net.train(); tot=0
            for xb, yb in trl:
                xb, yb = xb.to(dev), yb.to(dev)
                opt.zero_grad(); loss = lossf(net(xb), yb); loss.backward(); opt.step()
                tot += loss.item()*len(xb)
            print(f"epoch {ep+1}/{args.epochs} loss={tot/len(tr):.4f}")
        net.eval(); preds=[]
        with torch.no_grad():
            for xb,_ in tel:
                preds.append(net(xb.to(dev)).argmax(1).cpu().numpy())
        pred = np.concatenate(preds)
        torch.save({"state": net.state_dict(), "classes": classes}, os.path.join(args.out, "model.pt"))
    m = {"macro_f1": f1_score(yte_i, pred, average="macro"),
         "accuracy": accuracy_score(yte_i, pred),
         "weighted_f1": f1_score(yte_i, pred, average="weighted"),
         "classes": classes}
    json.dump(m, open(os.path.join(args.out, "metrics.json"), "w"), indent=2)
    cm = confusion_matrix(yte_i, pred)
    np.savetxt(os.path.join(args.out, "confusion.csv"), cm, fmt="%d", delimiter=",")
    print(json.dumps(m, indent=2))

# ---------------- train-supcon ----------------
def cmd_train_supcon(args):
    import torch, torch.nn as nn, torch.nn.functional as F
    from torch.utils.data import TensorDataset, DataLoader
    d = np.load(args.data, allow_pickle=True)
    Xtr, ytr = d["X_train"], d["y_train"]
    classes = sorted(set(ytr)); c2i = {c:i for i,c in enumerate(classes)}
    ytr_i = np.array([c2i[c] for c in ytr])
    os.makedirs(args.out, exist_ok=True)
    tr = TensorDataset(torch.tensor(Xtr), torch.tensor(ytr_i))
    trl = DataLoader(tr, batch_size=128, shuffle=True)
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
    def supcon(z, y, T=0.1):
        z = F.normalize(z, dim=1)
        sim = z @ z.t() / T
        mask = (y[:,None] == y[None,:]).float()
        sim = sim - sim.max(1, keepdim=True)[0].detach()
        exp = torch.exp(sim) * (1 - torch.eye(len(z), device=z.device))
        log_prob = sim - torch.log(exp.sum(1, keepdim=True) + 1e-12)
        return -(log_prob * mask).sum() / (mask.sum() + 1e-12)
    dev = "cuda" if torch.cuda.is_available() else "cpu"
    enc = Enc().to(dev); opt = torch.optim.Adam(enc.parameters(), lr=1e-4)
    for ep in range(args.epochs):
        enc.train(); tot=0
        for xb, yb in trl:
            xb, yb = xb.to(dev), yb.to(dev)
            opt.zero_grad(); z = enc(xb); loss = supcon(z, yb); loss.backward(); opt.step()
            tot += loss.item()*len(xb)
        print(f"epoch {ep+1}/{args.epochs} supcon_loss={tot/len(tr):.4f}")
    enc.eval()
    def embed(X):
        out=[]
        with torch.no_grad():
            for i in range(0, len(X), 256):
                out.append(enc(torch.tensor(X[i:i+256]).to(dev)).cpu().numpy())
        return np.concatenate(out)
    np.save(os.path.join(args.out, "emb_train.npy"), embed(Xtr))
    np.save(os.path.join(args.out, "emb_test.npy"),  embed(d["X_test"]))
    torch.save({"state": enc.state_dict(), "classes": classes}, os.path.join(args.out, "encoder.pt"))
    print("Saved encoder + embeddings")

# ---------------- gmm ----------------
def cmd_gmm(args):
    from sklearn.mixture import GaussianMixture
    from sklearn.metrics import f1_score, accuracy_score
    d = np.load(args.data, allow_pickle=True)
    classes = sorted(set(d["y_train"])); c2i = {c:i for i,c in enumerate(classes)}
    etr = np.load(os.path.join(args.encoder, "emb_train.npy"))
    ete = np.load(os.path.join(args.encoder, "emb_test.npy"))
    ytr = np.array([c2i[c] for c in d["y_train"]]); yte = np.array([c2i[c] for c in d["y_test"]])
    cent = np.stack([etr[ytr == k].mean(0) for k in range(len(classes))])
    cent /= np.linalg.norm(cent, axis=1, keepdims=True) + 1e-12
    cstr = etr @ cent.T; cste = ete @ cent.T
    gm = GaussianMixture(n_components=len(classes), covariance_type="full", random_state=42)
    gm.fit(cstr)
    clus_tr = gm.predict(cstr)
    from collections import Counter
    cluster_label = {}
    for c in range(len(classes)):
        labs = ytr[clus_tr == c]
        cluster_label[c] = Counter(labs).most_common(1)[0][0] if len(labs) else 0
    pred = np.array([cluster_label[c] for c in gm.predict(cste)])
    m = {"macro_f1": f1_score(yte, pred, average="macro"),
         "accuracy": accuracy_score(yte, pred),
         "weighted_f1": f1_score(yte, pred, average="weighted")}
    os.makedirs(args.out, exist_ok=True)
    json.dump(m, open(os.path.join(args.out, "metrics.json"), "w"), indent=2)
    np.save(os.path.join(args.out, "ll_test.npy"), gm.score_samples(cste))
    np.save(os.path.join(args.out, "pred_test.npy"), pred)
    np.save(os.path.join(args.out, "y_test.npy"), yte)
    print(json.dumps(m, indent=2))

# ---------------- sweep ----------------
def cmd_sweep(args):
    from sklearn.metrics import f1_score
    ll = np.load(os.path.join(args.gmm, "ll_test.npy"))
    pred = np.load(os.path.join(args.gmm, "pred_test.npy"))
    yte = np.load(os.path.join(args.gmm, "y_test.npy"))
    classes = sorted(set(yte))
    bg_idx = classes.index("background") if "background" in classes else 0
    rel_mask = np.array([y != bg_idx for y in yte])
    rows = []
    for pct in np.arange(0, 10.01, 0.5):
        thr = np.percentile(ll, pct)
        keep = ll >= thr
        if keep.sum() < len(keep) * 0.3: continue
        f1 = f1_score(yte[keep], pred[keep], average="macro")
        cov_all = (pred[keep] == yte[keep]).mean() * keep.mean()
        km = keep & rel_mask
        cov_rel = (pred[km] == yte[km]).mean() * km.sum() / rel_mask.sum() if rel_mask.sum() else 0.0
        rows.append((pct, f1, cov_all, cov_rel))
    os.makedirs(args.out, exist_ok=True)
    np.savetxt(os.path.join(args.out, "sweep.csv"), np.array(rows), delimiter=",", header="pct,macro_f1,cov_all,cov_rel", comments="")
    print("pct  f1   cov_all  cov_rel")
    for r in rows: print(f"{r[0]:4.1f} {r[1]:.3f} {r[2]:.3f}   {r[3]:.3f}")

# ---------------- main ----------------
def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build"); b.add_argument("--sni", required=True); b.add_argument("--out", required=True); b.set_defaults(func=cmd_build)
    t = sub.add_parser("train-softmax"); t.add_argument("--data", required=True); t.add_argument("--model", default="bilstm", choices=["bilstm","rf"]); t.add_argument("--out", required=True); t.add_argument("--epochs", type=int, default=30); t.set_defaults(func=cmd_train_softmax)
    s = sub.add_parser("train-supcon"); s.add_argument("--data", required=True); s.add_argument("--out", required=True); s.add_argument("--epochs", type=int, default=30); s.set_defaults(func=cmd_train_supcon)
    g = sub.add_parser("gmm"); g.add_argument("--encoder", required=True); g.add_argument("--data", required=True); g.add_argument("--out", required=True); g.set_defaults(func=cmd_gmm)
    w = sub.add_parser("sweep"); w.add_argument("--gmm", required=True); w.add_argument("--out", required=True); w.set_defaults(func=cmd_sweep)
    a = ap.parse_args(); a.func(a)

if __name__ == "__main__":
    main()
