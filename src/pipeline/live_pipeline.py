#!/usr/bin/env python3
"""Live Pipeline: Bắt traffic từ card WiFi -> AI -> Dashboard."""
import sys
import time
import pandas as pd
from collections import Counter
from nfstream import NFStreamer

# Import module dùng chung
sys.path.insert(0, __file__.rsplit("/", 1)[0])
from common import REQUIRED_FEATURES, ENGINEERED, extract_features_from_flow, predict_dataframe


def main():
    print("=" * 60)
    print("🚀 LIVE PIPELINE: CARD WIFI → AI → DASHBOARD")
    print("=" * 60)

    INTERFACE = "wlp61s0"
    print(f"🎧 Đang lắng nghe trên card: {INTERFACE}")
    print("💡 Mở Facebook/YouTube để xem kết quả.")
    print("🛑 Nhấn Ctrl+C để dừng.\n")

    streamer = NFStreamer(
        source=INTERFACE,
        statistical_analysis=True,
        idle_timeout=5,
        active_timeout=30,
        n_dissections=0,
    )

    flow_count = 0
    total_processed = 0
    preds = []

    try:
        for flow in streamer:
            total_processed += 1

            # Bộ lọc đồng bộ với GUI
            # if flow.bidirectional_packets <= 10:
                # continue
            # BỘ LỌC THÔNG MINH: Bỏ flow quá ngắn hoặc quá ít dữ liệu
            if flow.bidirectional_packets <= 20: 
                continue
            if flow.bidirectional_bytes < 1000:
                continue

            feat = extract_features_from_flow(flow)
            if feat is None:
                continue

            df = pd.DataFrame([feat])[REQUIRED_FEATURES]  # giữ tên cột
            try:
                labels, confs = predict_dataframe(df)
            except Exception as e:
                print(f"⚠️ Lỗi predict: {e}")
                continue

            label = labels[0]
            conf = confs[0]
            preds.append(label)
            flow_count += 1

            print(f"🔹 Flow #{flow_count}: {flow.src_ip}:{flow.src_port} -> {flow.dst_ip}:{flow.dst_port}")
            print(f"   📦 Packets: {flow.bidirectional_packets} | Bytes: {flow.bidirectional_bytes}")
            print(f"   🎯 Dự đoán: {label} (Độ tự tin: {conf:.1f}%)")
            if conf < 50:
                print("   ⚠️ CẢNH BÁO: Độ tự tin thấp!")
            print("-" * 50)

    except KeyboardInterrupt:
        print("\n🛑 Đã dừng Live Pipeline.")
    except Exception as e:
        print(f"\n❌ Lỗi: {e}")

    print("\n" + "#" * 60)
    print("📊 TỔNG KẾT LIVE PIPELINE")
    print("#" * 60)
    print(f"Tổng flow đã đọc: {total_processed}")
    print(f"Flow hợp lệ (>10 packets): {flow_count}")
    if flow_count > 0:
        print(f"Phân bố dự đoán: {dict(Counter(preds))}")
    print("#" * 60)


if __name__ == "__main__":
    main()