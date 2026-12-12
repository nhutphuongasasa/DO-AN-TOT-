#!/usr/bin/env python3
"""
Chạy pipeline y hệt gui_real_pipeline.py nhưng KHÔNG GUI.
Chỉ in kết quả ra terminal.

Cách xử lý GIỐNG GUI:
  1. Gọi subprocess `pcap_to_features.py` để sinh CSV tạm
  2. Đọc CSV → lọc bidirectional_packets > 10
  3. Predict bằng predict_dataframe (từ common.py)
  4. In từng flow ra terminal
  5. In đánh giá hiệu năng (thời gian, RAM, CPU)

Cách dùng:
    python3 src/pipeline/run_pcap_terminal.py facebook_15min.pcap
    python3 src/pipeline/run_pcap_terminal.py facebook_15min.pcap --label Social_Media
    python3 src/pipeline/run_pcap_terminal.py traffic.pcap --min-packets 20
    python3 src/pipeline/run_pcap_terminal.py traffic.pcap --csv-out result.csv
"""
import os
import sys
import time
import argparse
import subprocess
import psutil
import pandas as pd
from collections import Counter

# Import module dùng chung (giống GUI)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import REQUIRED_FEATURES, predict_dataframe, BASE_DIR

FEATURE_SCRIPT = os.path.join(BASE_DIR, "src", "extract", "pcap_to_features.py")


def run_pipeline(pcap_file, min_packets=10, ground_truth=None, csv_out=None):
    """Pipeline y hệt GUI nhưng in ra terminal."""

    # ===== 0. KIỂM TRA =====
    if not os.path.exists(pcap_file):
        print(f"❌ Không tìm thấy file: {pcap_file}")
        sys.exit(1)

    if not os.path.exists(FEATURE_SCRIPT):
        print(f"❌ Không tìm thấy script extract: {FEATURE_SCRIPT}")
        sys.exit(1)

    print(f"\n📂 File PCAP         : {pcap_file}")
    print(f"📏 Kích thước        : {os.path.getsize(pcap_file) / 1024 / 1024:.2f} MB")
    print(f"🔧 Ngưỡng lọc        : bidirectional_packets > {min_packets}")
    print(f"🧠 Features model cần: {len(REQUIRED_FEATURES)}")

    # ===== 1. ĐO BẮT ĐẦU =====
    start_time = time.time()
    process = psutil.Process(os.getpid())
    ram_before = process.memory_info().rss / (1024 * 1024)

    # ===== 2. GỌI pcap_to_features.py =====
    print(f"\n{'='*72}")
    print(f"⏳ BƯỚC 1: Trích xuất đặc trưng từ PCAP")
    print(f"{'='*72}")
    temp_csv = "temp_terminal_output.csv"
    if os.path.exists(temp_csv):
        os.remove(temp_csv)

    cmd = f'python3 "{FEATURE_SCRIPT}" "{pcap_file}" "{temp_csv}" Unknown'
    print(f"$ {cmd}")
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)

    if result.stdout:
        print(result.stdout.strip())
    if result.stderr and result.returncode != 0:
        print(f"⚠️  stderr: {result.stderr.strip()}")

    if not os.path.exists(temp_csv):
        print("❌ Lỗi: pcap_to_features.py không sinh được CSV.")
        sys.exit(1)

    # ===== 3. ĐỌC CSV + FILTER =====
    print(f"\n{'='*72}")
    print(f"⏳ BƯỚC 2: Đọc CSV và lọc flow")
    print(f"{'='*72}")
    df = pd.read_csv(temp_csv)
    print(f"   Tổng flow đọc từ CSV : {len(df)}")

    if "bidirectional_packets" in df.columns:
        df = df[df["bidirectional_packets"] > min_packets].copy()

    print(f"   Flow hợp lệ (>{min_packets} pkts): {len(df)}")

    if len(df) == 0:
        print(f"❌ Không có flow nào thỏa điều kiện (thử --min-packets nhỏ hơn).")
        if os.path.exists(temp_csv):
            os.remove(temp_csv)
        return

    # ===== 4. PREDICT =====
    print(f"\n{'='*72}")
    print(f"⏳ BƯỚC 3: AI đang dự đoán {len(df)} flow")
    print(f"{'='*72}\n")

    try:
        labels, confs = predict_dataframe(df)
    except Exception as e:
        print(f"❌ Lỗi predict: {e}")
        import traceback
        traceback.print_exc()
        if os.path.exists(temp_csv):
            os.remove(temp_csv)
        return

    # ===== 5. IN TỪNG FLOW (chỉ 20 đầu + confidence thấp) =====
    low_conf = 0
    for i, (idx, row) in enumerate(df.iterrows()):
        src_ip = row.get("src_ip", "N/A")
        dst_ip = row.get("dst_ip", "N/A")
        packets = int(row.get("bidirectional_packets", 0))
        label = labels[i]
        conf = confs[i]

        if conf < 50:
            low_conf += 1

        # Chỉ in 20 flow đầu + tất cả flow <50%
        if i < 20 or conf < 50:
            mark = "⚠️" if conf < 50 else "🔹"
            print(f"{mark} #{i+1:4d} | {str(src_ip):15s} -> {str(dst_ip):15s} | "
                  f"pkts={packets:6d} | {label:18s} ({conf:5.1f}%)")

    # ===== 6. ĐO KẾT THÚC =====
    end_time = time.time()
    total_time = end_time - start_time
    ram_after = process.memory_info().rss / (1024 * 1024)
    cpu = psutil.cpu_percent()

    # ===== 7. TỔNG KẾT =====
    print(f"\n{'='*72}")
    print(f"📊 ĐÁNH GIÁ HIỆU NĂNG (EDGE PERFORMANCE)")
    print(f"{'='*72}")
    print(f"Tổng số luồng xử lý     : {len(df)}")
    print(f"Tổng thời gian          : {total_time:.2f} giây")
    print(f"Thời gian TB/luồng      : {total_time / len(df) * 1000:.2f} ms")
    print(f"RAM tiêu thụ thêm       : {ram_after - ram_before:.2f} MB")
    print(f"CPU đang sử dụng        : {cpu}%")
    print(f"Confidence trung bình   : {confs.mean():.1f}%")
    print(f"Flow confidence < 50%   : {low_conf} ({low_conf / len(df) * 100:.1f}%)")

    print(f"\n📈 PHÂN BỐ DỰ ĐOÁN:")
    counter = Counter(labels)
    for lbl, cnt in counter.most_common():
        pct = cnt / len(df) * 100
        bar = "█" * max(1, int(pct / 2))
        print(f"   {lbl:20s} {cnt:5d} ({pct:5.1f}%) {bar}")

    # ===== 8. SO SÁNH NHÃN THẬT =====
    if ground_truth:
        correct = sum(1 for p in labels if p == ground_truth)
        acc = correct / len(df) * 100
        print(f"\n🎯 NHÃN THẬT           : {ground_truth}")
        print(f"🎯 ĐÚNG / TỔNG         : {correct} / {len(df)}")
        print(f"🎯 ACCURACY (recall)   : {acc:.2f}%")

    # ===== 9. XUẤT CSV =====
    if csv_out:
        out_df = df.copy()
        out_df["Predicted_Label"] = labels
        out_df["Confidence"] = confs
        out_df.to_csv(csv_out, index=False)
        print(f"\n💾 Đã lưu chi tiết ra: {csv_out}")

    print(f"{'='*72}\n")

    # ===== 10. CLEANUP =====
    if os.path.exists(temp_csv):
        os.remove(temp_csv)


# ============================================================
# COMMAND LINE
# ============================================================
def main():
    parser = argparse.ArgumentParser(
        description="Chạy ML pipeline trên PCAP (y hệt GUI nhưng terminal)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Ví dụ:
  python3 src/pipeline/run_pcap_terminal.py facebook_15min.pcap
  python3 src/pipeline/run_pcap_terminal.py facebook_15min.pcap --label Social_Media
  python3 src/pipeline/run_pcap_terminal.py traffic.pcap --min-packets 20 --csv-out result.csv
        """
    )
    parser.add_argument("pcap", help="Đường dẫn file .pcap / .pcapng")
    parser.add_argument("--label", default=None,
                        help="Nhãn ground truth để so sánh accuracy")
    parser.add_argument("--min-packets", type=int, default=10,
                        help="Ngưỡng lọc (mặc định 10)")
    parser.add_argument("--csv-out", default=None,
                        help="Xuất CSV chi tiết")

    args = parser.parse_args()
    run_pipeline(args.pcap, args.min_packets, args.label, args.csv_out)


if __name__ == "__main__":
    main()