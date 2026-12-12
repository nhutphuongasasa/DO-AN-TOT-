#!/usr/bin/env python3
"""
pcap_to_ml.py — TỰ CHỨA HOÀN TOÀN, không gọi file nào khác.

Quy trình:
  1. Đọc pcap bằng NFStream
  2. Trích 58 feature NFS từ mỗi flow
  3. Tính 6 feature engineered (ratio) đúng công thức train (EPS=1)
  4. Predict bằng Random Forest
  5. In kết quả + lưu CSV chi tiết (64 features + predicted label)

Cách dùng:
  python3 src/pipeline/pcap_to_ml.py facebook_15min.pcap Social_Media
  python3 src/pipeline/pcap_to_ml.py traffic.pcap Unknown --min-packets 50
  python3 src/pipeline/pcap_to_ml.py traffic.pcap Video_Streaming --csv-out /tmp/out.csv
"""
import os
import sys
import time
import argparse
import numpy as np
import pandas as pd
import joblib
from collections import Counter
from nfstream import NFStreamer

# ============================================================
# CẤU HÌNH ĐƯỜNG DẪN
# ============================================================
BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
RESULTS_DIR = os.path.join(BASE_DIR, "results")

MODEL_PATH = os.path.join(RESULTS_DIR, "rf_category_final.pkl")
LE_PATH    = os.path.join(RESULTS_DIR, "le_category_final.pkl")

# ============================================================
# 58 FEATURE NFS (model cần, KHÔNG có protocol)
# ============================================================
NFS_FEATURES = [
    "ip_version",
    "bidirectional_packets", "bidirectional_duration_ms", "bidirectional_bytes",
    "bidirectional_min_ps", "bidirectional_mean_ps", "bidirectional_stddev_ps", "bidirectional_max_ps",
    "src2dst_min_ps", "src2dst_mean_ps", "src2dst_stddev_ps", "src2dst_max_ps",
    "dst2src_min_ps", "dst2src_mean_ps", "dst2src_stddev_ps", "dst2src_max_ps",
    "bidirectional_min_piat_ms", "bidirectional_mean_piat_ms",
    "bidirectional_stddev_piat_ms", "bidirectional_max_piat_ms",
    "src2dst_min_piat_ms", "src2dst_mean_piat_ms",
    "src2dst_stddev_piat_ms", "src2dst_max_piat_ms",
    "dst2src_min_piat_ms", "dst2src_mean_piat_ms",
    "dst2src_stddev_piat_ms", "dst2src_max_piat_ms",
    "src2dst_duration_ms", "src2dst_packets", "src2dst_bytes",
    "dst2src_duration_ms", "dst2src_packets", "dst2src_bytes",
    "bidirectional_syn_packets", "bidirectional_cwr_packets", "bidirectional_ece_packets",
    "bidirectional_urg_packets", "bidirectional_ack_packets", "bidirectional_psh_packets",
    "bidirectional_rst_packets", "bidirectional_fin_packets",
    "src2dst_syn_packets", "src2dst_cwr_packets", "src2dst_ece_packets",
    "src2dst_urg_packets", "src2dst_ack_packets", "src2dst_psh_packets",
    "src2dst_rst_packets", "src2dst_fin_packets",
    "dst2src_syn_packets", "dst2src_cwr_packets", "dst2src_ece_packets",
    "dst2src_urg_packets", "dst2src_ack_packets", "dst2src_psh_packets",
    "dst2src_rst_packets", "dst2src_fin_packets",
]

# 6 feature engineered (tính từ NFS)
RATIO_FEATURES = [
    "Down_Up_Byte_Ratio",
    "Down_Up_Packet_Ratio",
    "Avg_Packet_Size",
    "Burstiness",
    "Piat_Variation",
    "Syn_Ack_Ratio",
]


def extract_flow_features(flow):
    """Trích 64 features (58 NFS + 6 ratio) từ 1 NFStream flow."""
    feat = {}

    # 58 NFS features
    for col in NFS_FEATURES:
        try:
            feat[col] = getattr(flow, col)
        except AttributeError:
            feat[col] = 0

    # 6 ratio — CÔNG THỨC KHỚP train_models_balanced.py (EPS=1)
    EPS = 1
    feat["Down_Up_Byte_Ratio"]   = flow.dst2src_bytes          / (flow.src2dst_bytes          + EPS)
    feat["Down_Up_Packet_Ratio"] = flow.dst2src_packets        / (flow.src2dst_packets        + EPS)
    feat["Avg_Packet_Size"]      = flow.bidirectional_bytes    / (flow.bidirectional_packets  + EPS)
    feat["Burstiness"]           = flow.bidirectional_max_ps   / (flow.bidirectional_mean_ps  + EPS)
    feat["Piat_Variation"]       = flow.bidirectional_stddev_piat_ms / (flow.bidirectional_mean_piat_ms + EPS)
    feat["Syn_Ack_Ratio"]        = flow.bidirectional_syn_packets / (flow.bidirectional_ack_packets + EPS)

    return feat


def main():
    parser = argparse.ArgumentParser(
        description="pcap_to_ml.py — tự đọc pcap, trích 64 features, predict",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Ví dụ:
  python3 src/pipeline/pcap_to_ml.py facebook_15min.pcap Social_Media
  python3 src/pipeline/pcap_to_ml.py traffic.pcap Unknown --min-packets 50
  python3 src/pipeline/pcap_to_ml.py traffic.pcap Video_Streaming --csv-out /tmp/out.csv
        """
    )
    parser.add_argument("pcap", help="File .pcap / .pcapng")
    parser.add_argument("label", nargs="?", default="Unknown",
                        help="Nhãn thật (ground truth) để đánh giá accuracy")
    parser.add_argument("--min-packets", type=int, default=10,
                        help="Ngưỡng lọc bidirectional_packets (mặc định 10)")
    parser.add_argument("--csv-out", default=None,
                        help="Xuất kết quả chi tiết ra CSV")

    args = parser.parse_args()
    pcap_file = args.pcap
    label = args.label

    # ===== Kiểm tra =====
    if not os.path.exists(pcap_file):
        print(f"❌ Không tìm thấy file: {pcap_file}")
        sys.exit(1)
    if not os.path.exists(MODEL_PATH):
        print(f"❌ Không tìm thấy model: {MODEL_PATH}")
        sys.exit(1)

    print(f"\n{'='*72}")
    print(f"📂 File PCAP     : {pcap_file}")
    print(f"📏 Kích thước    : {os.path.getsize(pcap_file) / 1024 / 1024:.2f} MB")
    print(f"🏷️  Nhãn thật     : {label}")
    print(f"🔧 Ngưỡng lọc    : bidirectional_packets > {args.min_packets}")
    print(f"{'='*72}\n")

    # ===== Load model =====
    print(f"🤖 Đang load model: {os.path.basename(MODEL_PATH)}")
    rf = joblib.load(MODEL_PATH)
    le = joblib.load(LE_PATH)
    REQUIRED_FEATURES = list(rf.feature_names_in_)
    print(f"✅ Model cần {len(REQUIRED_FEATURES)} features\n")

    # ===== Đọc pcap bằng NFStream =====
    print(f"🔄 Đang đọc pcap bằng NFStream...")
    streamer = NFStreamer(
        source=pcap_file,
        statistical_analysis=True,
        idle_timeout=5,
        active_timeout=30,
        n_dissections=0,
    )

    start_time = time.time()
    total_read = 0
    total_valid = 0
    rows = []           # lưu toàn bộ feature (để xuất CSV)
    meta = []           # src_ip, dst_ip, src_port, dst_port

    for flow in streamer:
        total_read += 1

        if flow.bidirectional_packets <= args.min_packets:
            continue

        feat = extract_flow_features(flow)
        rows.append(feat)
        meta.append({
            "src_ip": flow.src_ip,
            "dst_ip": flow.dst_ip,
            "src_port": flow.src_port,
            "dst_port": flow.dst_port,
            "protocol": flow.protocol,
        })
        total_valid += 1

        # In mỗi 500 flow để thấy tiến độ
        if total_valid % 500 == 0:
            print(f"   ... đã xử lý {total_valid} flow")

    read_time = time.time() - start_time
    print(f"✅ Đọc xong: {total_read} flow, giữ lại {total_valid} flow (>{args.min_packets} pkts)")
    print(f"   Thời gian đọc: {read_time:.2f}s\n")

    if total_valid == 0:
        print("❌ Không có flow nào thỏa điều kiện.")
        sys.exit(1)

    # ===== Tạo DataFrame =====
    df = pd.DataFrame(rows)
    df_meta = pd.DataFrame(meta)

    # Đảm bảo không có NaN/inf
    df.replace([np.inf, -np.inf], np.nan, inplace=True)
    df.fillna(0, inplace=True)

    # ===== Predict =====
    print(f"{'='*72}")
    print(f"▶ Dự đoán {total_valid} flow bằng Random Forest")
    print(f"{'='*72}")

    try:
        X = df[REQUIRED_FEATURES]
        pred_idx = rf.predict(X)
        labels = le.inverse_transform(pred_idx)
        confs = rf.predict_proba(X).max(axis=1) * 100
    except Exception as e:
        print(f"❌ Lỗi predict: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)

    # ===== In flow mẫu =====
    print(f"\n🔹 20 flow đầu tiên:")
    for i in range(min(20, total_valid)):
        m = meta[i]
        lbl = labels[i]
        cf = confs[i]
        mark = "⚠️" if cf < 50 else "🔹"
        print(f"   {mark} #{i+1:3d} | {m['src_ip']:15s} -> {m['dst_ip']:15s} | "
              f"pkts={df['bidirectional_packets'].iloc[i]:6d} | "
              f"{lbl:18s} ({cf:5.1f}%)")

    low_conf = (confs < 50).sum()

    # ===== Tổng kết =====
    elapsed = time.time() - start_time
    print(f"\n{'='*72}")
    print(f"📊 TỔNG KẾT")
    print(f"{'='*72}")
    print(f"Nhãn thực tế (giả định) : {label}")
    print(f"Tổng flow dự đoán       : {total_valid}")
    print(f"Tổng thời gian          : {elapsed:.2f} giây")
    print(f"Thời gian TB/flow       : {elapsed / total_valid * 1000:.2f} ms")
    print(f"Confidence trung bình   : {confs.mean():.1f}%")
    print(f"Flow confidence < 50%   : {low_conf} ({low_conf/total_valid*100:.1f}%)")

    print(f"\n📈 PHÂN BỐ DỰ ĐOÁN:")
    for lbl, cnt in Counter(labels).most_common():
        pct = cnt / total_valid * 100
        bar = "█" * max(1, int(pct / 2))
        print(f"   {lbl:20s} {cnt:5d} ({pct:5.1f}%) {bar}")

    # ===== Accuracy =====
    if label != "Unknown":
        correct = sum(1 for p in labels if p == label)
        acc = correct / total_valid * 100
        print(f"\n🎯 ĐÁNH GIÁ ĐỘ CHÍNH XÁC:")
        print(f"   Nhãn thật        : {label}")
        print(f"   Đúng / Tổng      : {correct} / {total_valid}")
        print(f"   Accuracy (recall): {acc:.2f}%")

    # ===== Xuất CSV =====
    out_csv = args.csv_out
    if out_csv is None:
        out_dir = os.path.join(BASE_DIR, "dataset", f"pipeline_{os.path.splitext(os.path.basename(pcap_file))[0]}")
        os.makedirs(out_dir, exist_ok=True)
        out_csv = os.path.join(out_dir, "predictions.csv")

    # Ghép metadata + features + kết quả
    df_out = pd.concat([df_meta, df, pd.DataFrame({
        "Predicted_Label": labels,
        "Confidence": confs,
    })], axis=1)
    df_out.to_csv(out_csv, index=False)

    print(f"\n💾 Đã lưu kết quả chi tiết (64 features + label): {out_csv}")
    print(f"   Tổng cột trong file: {len(df_out.columns)}")
    print(f"   (6 metadata + 64 features + 2 kết quả)")
    print(f"{'='*72}\n")


if __name__ == "__main__":
    main()