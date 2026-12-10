#!/usr/bin/env python3
"""Pipeline Hoàn Chỉnh: PCAP -> Filter -> Feature -> AI -> Dashboard."""
import sys
import os
import time
import pandas as pd
import joblib
from collections import Counter
from sklearn.metrics import accuracy_score, recall_score
from importlib import import_module

# Import các module
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
feature_extractor = import_module("feature_extractor")
ai_model = import_module("ai_model")

def main():
    if len(sys.argv) < 2:
        print("Cách dùng: python src/pipeline/run_pipeline_smart.py <file.pcap> [delay]")
        sys.exit(1)
    
    pcap_file = sys.argv[1]
    delay = float(sys.argv[2]) if len(sys.argv) > 2 else 0.01
    
    print("="*60)
    print("🚀 SMART PIPELINE: PCAP → LỌC NHIỄU → FEATURE → AI → DASHBOARD")
    print("="*60)
    print(f"📁 Input: {pcap_file}")
    print("="*60)

    # 1. Trích xuất feature
    temp_csv = "temp_pipeline_smart.csv"
    print("🔄 Bước 1: Trích xuất đặc trưng từ PCAP...")
    os.system(f"python3 src/extract/pcap_to_features.py {pcap_file} {temp_csv} Social_Media > /dev/null 2>&1")
    
    # 2. Load dữ liệu và BỘ LỌC (>10 packets)
    print("🧹 Bước 2: Lọc nhiễu (loại bỏ flow < 10 packets)...")
    df = pd.read_csv(temp_csv)
    total_flows = len(df)
    df_filtered = df[df["bidirectional_packets"] > 10].copy()
    print(f"   -> Tổng số flow: {total_flows}")
    print(f"   -> Flow hợp lệ (>10 pkts): {len(df_filtered)}")
    
    if len(df_filtered) == 0:
        print("❌ Không có flow hợp lệ nào sau khi lọc.")
        return

    # 3. Khởi tạo AI
    required_features = feature_extractor.load_feature_names()
    clf = ai_model.AIClassifier()
    
    print("\n▶ BẮT ĐẦU DỰ ĐOÁN TỪNG FLOW...\n")
    
    preds = []
    # 4. Chạy dự đoán từng flow
    for i, row in df_filtered.iterrows():
        X = row[required_features].to_frame().T
        label, confidence = clf.predict(X)
        preds.append(label)
        
        # Hiển thị (chỉ in 15 flow đầu để màn hình không bị rối)
        if len(preds) <= 15:
            print(f"🔹 Flow #{len(preds)}: {row['bidirectional_packets']} packets | {row['bidirectional_bytes']} bytes")
            print(f"   🎯 Dự đoán: {label} (Độ tự tin: {confidence:.1f}%)")
            if confidence < 50:
                print(f"   ⚠️ CẢNH BÁO: Độ tự tin thấp! (Có thể là Unknown)")
            print("-" * 50)
        
        time.sleep(delay)

    # 5. Tổng kết
    print("\n" + "#"*60)
    print("📊 TỔNG KẾT PIPELINE")
    print("#"*60)
    
    y_true = clf.le.transform(df_filtered["Label"])
    pred_indices = clf.rf.predict(df_filtered[required_features])
    acc = accuracy_score(y_true, pred_indices)
    rec = recall_score(y_true, pred_indices, labels=[clf.le.transform(["Social_Media"])[0]], average=None, zero_division=0)[0]
    
    print(f"Tổng flow xử lý: {len(df_filtered)}")
    print(f"Phân bố dự đoán: {dict(Counter(preds))}")
    print(f"📈 Accuracy: {acc:.4f} ({acc*100:.2f}%)")
    print(f"📈 Recall (Social_Media): {rec:.4f} ({rec*100:.2f}%)")
    print("#"*60)
    print("✅ HOÀN TẤT!")

if __name__ == "__main__":
    main()
