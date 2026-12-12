"""Module dùng chung: load model, feature engineering, predict."""
import os
import joblib
import pandas as pd

# ===== PATH TUYỆT ĐỐI =====
BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
RESULTS_DIR = os.path.join(BASE_DIR, "results")

MODEL_PATH = os.path.join(RESULTS_DIR, "rf_category_final.pkl")
LE_PATH    = os.path.join(RESULTS_DIR, "le_category_final.pkl")

# ===== LOAD 1 LẦN =====
print("🤖 Đang load AI Model...")
rf = joblib.load(MODEL_PATH)
le = joblib.load(LE_PATH)

# ✅ LẤY TRỰC TIẾP TỪ MODEL — không đọc CSV nữa
REQUIRED_FEATURES = list(rf.feature_names_in_)
print(f"✅ Sẵn sàng với {len(REQUIRED_FEATURES)} features")

# 6 feature engineered (không có sẵn trong NFStream)
ENGINEERED = {
    "Down_Up_Byte_Ratio",
    "Down_Up_Packet_Ratio",
    "Avg_Packet_Size",
    "Burstiness",
    "Piat_Variation",
    "Syn_Ack_Ratio",
}

def _safe_div(a, b):
    return a / b if b not in (0, None) else 0.0

def extract_features_from_flow(flow):
    """Trích feature từ 1 flow NFStream, bao gồm feature engineered."""
    try:
        feat = {col: getattr(flow, col) for col in REQUIRED_FEATURES if col not in ENGINEERED}
    except AttributeError:
        return None

    feat["Down_Up_Byte_Ratio"]   = _safe_div(flow.dst2src_bytes, flow.src2dst_bytes)
    feat["Down_Up_Packet_Ratio"] = _safe_div(flow.dst2src_packets, flow.src2dst_packets)
    feat["Avg_Packet_Size"]      = _safe_div(flow.bidirectional_bytes, flow.bidirectional_packets)
    feat["Burstiness"]           = _safe_div(flow.bidirectional_stddev_ps, flow.bidirectional_mean_ps)
    feat["Piat_Variation"]       = _safe_div(flow.bidirectional_stddev_piat_ms, flow.bidirectional_mean_piat_ms)
    feat["Syn_Ack_Ratio"]        = _safe_div(flow.bidirectional_syn_packets, flow.bidirectional_ack_packets)
    return feat

def predict_dataframe(df):
    """Predict cho DataFrame đã có đủ feature. Trả về (labels, confidences)."""
    X = df[REQUIRED_FEATURES]
    pred_idx = rf.predict(X)
    labels = le.inverse_transform(pred_idx)
    confidences = rf.predict_proba(X).max(axis=1) * 100
    return labels, confidences