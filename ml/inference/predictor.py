from __future__ import annotations
import json, sys
from pathlib import Path
import numpy as np
import lightgbm as lgb
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "common" / "window"))
from packet_window import extract_window_features

KNOWN = ['Generative_AI', 'Social_Network', 'Video_Conference', 'Video_Streaming', 'Video_Short_Social']
MODEL_PATH = ROOT / 'ml/train/output_5class_ws20/model_5class.txt'
REPORT_PATH = ROOT / 'ml/train/output_5class_ws20/report.json'
CLIP = {'dl_ul_byte_ratio':(0,1e6),'dl_ul_packet_ratio':(0,1e6),
        'quarter_ratio_1':(0,1e6),'quarter_ratio_2':(0,1e6),
        'quarter_ratio_3':(0,1e6),'quarter_ratio_4':(0,1e6),
        'half_ratio_1':(0,1e6),'half_ratio_2':(0,1e6),
        'delta_R':(-1e6,1e6),'streaming_index':(0,1)}

class Predictor:
    def __init__(self):
        self.booster = lgb.Booster(model_file=str(MODEL_PATH))
        with open(REPORT_PATH) as f: self.feats = json.load(f)['features']
        print(f"✅ Model 5 nhãn: {len(self.feats)} feature")
    def predict(self, window, client_ip, server_ip):
        try:
            f = extract_window_features(window, client_ip=client_ip, server_ip=server_ip,
                                        window_id=0, flow_id='', window_size=len(window))
        except ValueError:
            return None, 0.0
        for c,(lo,hi) in CLIP.items():
            if c in f: f[c] = max(lo, min(hi, f[c]))
        X = np.array([[f.get(k,0.0) for k in self.feats]])
        proba = self.booster.predict(X)[0]
        return KNOWN[int(np.argmax(proba))], float(np.max(proba))
