#!/usr/bin/env python3
"""Live Pipeline: Bắt traffic từ card WiFi -> Lọc -> AI -> Dashboard."""
import sys
import time
import joblib
import pandas as pd
from collections import Counter
from nfstream import NFStreamer

def main():
    print("="*60)
    print("🚀 LIVE PIPELINE: CARD WIFI → LỌC NHIỄU → AI → DASHBOARD")
    print("="*60)
    
    # Cấu hình card mạng (sửa lại nếu cần)
    INTERFACE = "wlp61s0" 
    
    print(f"🎧 Đang lắng nghe trên card: {INTERFACE}")
    print("💡 Mẹo: Mở Facebook/YouTube để xem kết quả dự đoán real-time.")
    print("🛑 Nhấn Ctrl+C để dừng.\n")

    # Load model
    print("🤖 Load AI Model...")
    rf = joblib.load("results/rf_balanced_13app.pkl")
    le = joblib.load("results/le_balanced_13app.pkl")
    required_features = list(rf.feature_names_in_)
    print("✅ Model loaded!\n")

    # Khởi tạo NFStreamer để bắt live
    streamer = NFStreamer(
        source=INTERFACE,
        statistical_analysis=True,
        idle_timeout=5,      # Kết thúc flow sau 5s không hoạt động
        active_timeout=30,   # Kết thúc flow sau 30s hoạt động
        n_dissections=0
    )

    flow_count = 0
    total_processed = 0
    preds = []

    try:
        for flow in streamer:
            total_processed += 1
            
            # BỘ LỌC: Chỉ xử lý flow > 10 packets (giống file pcap)
            if flow.bidirectional_packets <= 10:
                continue

            # Trích xuất feature
            try:
                features = {col: getattr(flow, col) for col in required_features}
            except AttributeError:
                continue

            # Dự đoán
            X = pd.DataFrame([features])
            pred_idx = rf.predict(X)[0]
            pred_label = le.inverse_transform([pred_idx])[0]
            proba = rf.predict_proba(X)[0]
            confidence = max(proba) * 100
            
            preds.append(pred_label)
            flow_count += 1

            # Dashboard
            print(f"🔹 Flow #{flow_count}: {flow.src_ip}:{flow.src_port} -> {flow.dst_ip}:{flow.dst_port}")
            print(f"   📦 Packets: {flow.bidirectional_packets} | Bytes: {flow.bidirectional_bytes}")
            print(f"   🎯 Dự đoán: {pred_label} (Độ tự tin: {confidence:.1f}%)")
            if confidence < 50:
                print(f"   ⚠️ CẢNH BÁO: Độ tự tin thấp!")
            print("-" * 50)

    except KeyboardInterrupt:
        print("\n🛑 Đã dừng Live Pipeline.")
    except Exception as e:
        print(f"\n❌ Lỗi: {e}")

    # Tổng kết
    print("\n" + "#"*60)
    print("📊 TỔNG KẾT LIVE PIPELINE")
    print("#"*60)
    print(f"Tổng flow đã đọc: {total_processed}")
    print(f"Flow hợp lệ (>10 packets): {flow_count}")
    if flow_count > 0:
        print(f"Phân bố dự đoán: {dict(Counter(preds))}")
    print("#"*60)

if __name__ == "__main__":
    main()
