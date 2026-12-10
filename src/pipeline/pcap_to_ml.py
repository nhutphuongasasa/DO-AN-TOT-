#!/usr/bin/env python3
import os, sys, subprocess, joblib, pandas as pd, glob, shutil
from collections import Counter

def main():
    if len(sys.argv) < 3:
        print("Cách dùng: python src/pipeline/pcap_to_ml.py <file.pcap> <label>")
        print("Ví dụ: python src/pipeline/pcap_to_ml.py facebook_15min.pcap Social_Media")
        sys.exit(1)

    pcap_file = sys.argv[1]
    label = sys.argv[2]
    
    if not os.path.exists(pcap_file):
        print(f"❌ Không tìm thấy file: {pcap_file}")
        sys.exit(1)

    base_name = os.path.splitext(os.path.basename(pcap_file))[0]
    out_dir = f"dataset/pipeline_{base_name}"
    out_csv = f"{out_dir}/{base_name}_features.csv"
    os.makedirs(out_dir, exist_ok=True)

    # ==========================================
    # BƯỚC 1: TÁCH FLOW TỪ PCAP
    # ==========================================
    print(f"\n{'='*60}")
    print(f"▶ BƯỚC 1: Tách flow từ {pcap_file}")
    print(f"{'='*60}")
    
    # Tạo thư mục chứa pcap để sni_clean quét
    tmp_pcap_dir = f"{out_dir}/raw_pcap"
    os.makedirs(tmp_pcap_dir, exist_ok=True)
    shutil.copy(pcap_file, f"{tmp_pcap_dir}/{os.path.basename(pcap_file)}")
    
    # Chạy sni_clean (lưu ý: sửa lỗi rawip đã tắt từ trước)
    cmd = f"python3 src/extract/sni_clean.py {out_dir}/flows {tmp_pcap_dir}"
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if result.returncode != 0:
        print(f"❌ Lỗi tách flow: {result.stderr}")
        # Không thoát, vì có thể pcap đã sạch, không cần tách flow
        print("⚠️ Bỏ qua bước tách flow, chuyển sang trích feature...")
    else:
        print(result.stdout)

    # ==========================================
    # BƯỚC 2: TRÍCH XUẤT 59 FEATURE NFS
    # ==========================================
    print(f"\n{'='*60}")
    print(f"▶ BƯỚC 2: Trích xuất 59 feature NFS")
    print(f"{'='*60}")
    
    cmd = f"python3 src/extract/pcap_to_features.py {pcap_file} {out_csv} {label}"
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if result.returncode != 0:
        print(f"❌ Lỗi trích feature: {result.stderr}")
        sys.exit(1)
    print(result.stdout)

    # ==========================================
    # BƯỚC 3: DỰ ĐOÁN BẰNG ML
    # ==========================================
    print(f"\n{'='*60}")
    print(f"▶ BƯỚC 3: Dự đoán bằng Random Forest")
    print(f"{'='*60}")
    
    rf = joblib.load("models/RF_retrained.pkl")
    le = joblib.load("models/label_encoder_retrained.pkl")
    
    df = pd.read_csv(out_csv)
    print(f"Số flow: {len(df)}")
    
    X_new = df.drop(columns=["Label"], errors="ignore")
    if hasattr(rf, "feature_names_in_"):
        X_new = X_new[list(rf.feature_names_in_)]
        
    pred = rf.predict(X_new)
    pred_labels = le.inverse_transform(pred)
    
    print(f"\nNhãn thực tế: {label}")
    print(f"Phân bố dự đoán: {dict(Counter(pred_labels))}")
    
    # Đánh giá
    from sklearn.metrics import accuracy_score, recall_score
    y_true = le.transform(df["Label"])
    acc = accuracy_score(y_true, pred)
    rec = recall_score(y_true, pred, labels=[le.transform([label])[0]], average=None, zero_division=0)[0]
    
    print(f"\n📊 Accuracy: {acc:.4f}")
    print(f"📊 Recall ({label}): {rec:.4f}")
    
    # Lưu kết quả
    df["Predicted_Label"] = pred_labels
    result_csv = f"{out_dir}/{base_name}_predictions.csv"
    df.to_csv(result_csv, index=False)
    print(f"\n✅ Đã lưu: {result_csv}")

if __name__ == "__main__":
    main()
