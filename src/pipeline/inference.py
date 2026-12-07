# src/pipeline/inference.py
import os
import numpy as np
import torch
from sklearn.mixture import GaussianMixture
from collections import Counter
from .config import MODEL_DIR, DATA_PATH
from .model import Enc

class InferenceEngine:
    def __init__(self):
        self.dev = "cuda" if torch.cuda.is_available() else "cpu"
        self.enc = Enc().to(self.dev)
        
        # Load encoder
        ckpt = torch.load(os.path.join(MODEL_DIR, "encoder.pt"), map_location=self.dev, weights_only=False)
        self.enc.load_state_dict(ckpt["state"])
        self.classes = ckpt["classes"]
        self.enc.eval()

        # Load dữ liệu để fit lại GMM
        d = np.load(DATA_PATH, allow_pickle=True)
        etr = np.load(os.path.join(MODEL_DIR, "emb_train.npy"))
        ytr = np.array([self.classes.index(c) for c in d["y_train"]])
        
        self.cent = np.stack([etr[ytr == k].mean(0) for k in range(len(self.classes))])
        self.cent /= np.linalg.norm(self.cent, axis=1, keepdims=True) + 1e-12

        cstr = etr @ self.cent.T
        self.gm = GaussianMixture(n_components=len(self.classes), covariance_type="full", random_state=42)
        self.gm.fit(cstr)
        
        clus_tr = self.gm.predict(cstr)
        self.cluster_label = {c: Counter(ytr[clus_tr == c]).most_common(1)[0][0] for c in range(len(self.classes))}

    def predict(self, feat):
        with torch.no_grad():
            x = torch.tensor(feat).unsqueeze(0).to(self.dev)
            emb = self.enc(x).cpu().numpy()
            
        cos_sim = emb @ self.cent.T
        cluster_idx = self.gm.predict(cos_sim)[0]
        ll_score = self.gm.score_samples(cos_sim)[0]
        pred_label = self.classes[self.cluster_label[cluster_idx]]
        confidence = "HIGH" if ll_score > -5 else "MEDIUM" if ll_score > -10 else "LOW"
        
        return pred_label, float(ll_score), confidence