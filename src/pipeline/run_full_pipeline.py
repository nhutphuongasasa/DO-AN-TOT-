#!/usr/bin/env python3
import os, sys, subprocess, joblib, pandas as pd
from collections import Counter

def run_cmd(cmd, desc):
    print(f"\n{'='*60}\n▶ {desc}\n{'='*60}")
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if result.returncode != 0:
        print(f"❌ LỖI: {result.stderr}")
        sys.exit(1)
    print(result.stdout)

def main():
    if len(sys.argv) < 3:
        print("Cách dùng: python src/pipeline/run_full_pipeline.py <file.pcap> <label>")
        sys.exit(1)

    pcap_file = sys.argv[1]
    label = sys.argv[2]
    base_name = os.path.splitext(os.path.basename(pcap_file))[0]
    out_dir = f"dataset/pipeline_{base_name}"
    out_csv = f"{out_dir}/{base_name}_features.csv"
    os.makedirs(out_dir, exist_ok=True)

    # BƯỚC 1: TRÍCH XUẤT FEATURE (Bỏ qua tách flow nếu pcap đã sạch)
    run_cmd(
        f"python3 src/extract/pcap_to_features.py {pcap_file} {out_csv} {label}",
        "BƯỚC 1: Trích xuất 59 feature NFS từ PCAP"
    )

    # BƯỚC 2: DỰ ĐOÁN BẰNG MODEL ML
    print(f"\n{'='*60}\n▶ BƯỚC 2: Dự đoán bằng Random Forest\n{'='*60}")
    rf = joblib.load("models/RF_retrained.pkl")
    le = joblib.load("models/label_encoder_retrained.pkl")
    
    df = pd.read_csv(out_csv)
    print(f"Số flow trích xuất được: {len(df)}")
    
    X_new = df.drop(columns=["Label"], errors="ignore")
    if hasattr(rf, "feature_names_in_"):
        X_new = X_new[list(rf.feature_names_in_)]
        
    pred = rf.predict(X_new)
    pred_labels = le.inverse_transform(pred)
    
    print(f"\nNhãn thực tế: {label}")
    print(f"Phân bố dự đoán: {dict(Counter(pred_labels))}")
    
    df["Predicted_Label"] = pred_labels
    result_csv = f"{out_dir}/{base_name}_predictions.csv"
    df.to_csv(result_csv, index=False)
    print(f"\n✅ Đã lưu kết quả dự đoán: {result_csv}")

if __name__ == "__main__":
    main()
