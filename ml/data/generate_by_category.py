"""
generate_by_category.py
Tạo dataset riêng lẻ cho từng nhóm, từng window size.
Tránh tràn RAM bằng cách xử lý từng PCAP một.
"""

import argparse
import subprocess
import sys
from pathlib import Path
import pandas as pd

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--category", required=True, help="Tên nhóm (VD: Generative_AI, Music, Social_Network, Video_Short_Social)")
    parser.add_argument("--app", required=True, help="Tên app (VD: chatgpt, claude, spotify, facebook, youtube, tiktok)")
    parser.add_argument("--pcap-dir", required=True, help="Thư mục chứa PCAP")
    parser.add_argument("--window-sizes", default="5,10,20", help="Danh sách window size")
    parser.add_argument("--local-ip", default="192.168.1.28")
    parser.add_argument("--min-flow-packets", type=int, default=10)
    args = parser.parse_args()

    pcap_dir = Path(args.pcap_dir)
    if not pcap_dir.exists():
        print(f"Lỗi: {pcap_dir} không tồn tại")
        sys.exit(1)

    pcaps = list(pcap_dir.glob("*.pcap"))
    if not pcaps:
        print(f"Không tìm thấy file .pcap trong {pcap_dir}")
        sys.exit(1)

    print(f"Xử lý {len(pcaps)} file PCAP cho {args.category}/{args.app}")

    for ws in args.window_sizes.split(","):
        ws = ws.strip()
        print(f"\n--- Window {ws} ---")
        
        # Tạo thư mục tạm chỉ chứa 1 PCAP để tránh quét toàn bộ
        temp_dir = Path(f"temp_{args.app}_ws{ws}")
        temp_dir.mkdir(exist_ok=True)
        
        # Chạy build_dataset cho từng PCAP
        all_dfs = []
        for pcap in pcaps:
            # Copy 1 file vào thư mục tạm
            import shutil
            shutil.copy(pcap, temp_dir / pcap.name)
            
            output_csv = f"ml/data/window_{ws}/{args.category}_{args.app}_ws{ws}.csv"
            
            cmd = [
                sys.executable, "ml/train/build_dataset.py",
                "--input", str(temp_dir),
                "--output", output_csv,
                "--window-sizes", ws,
                "--stride-mode", "same",
                "--local-ip", args.local_ip,
                "--min-flow-packets", str(args.min_flow_packets)
            ]
            
            subprocess.run(cmd, check=True)
            
            # Đọc và gộp
            if Path(output_csv).exists():
                df = pd.read_csv(output_csv)
                df['label'] = args.category
                df['app'] = args.app
                all_dfs.append(df)
            
            # Xóa file tạm
            (temp_dir / pcap.name).unlink()
        
        # Gộp tất cả PCAP của app này cho window này
        if all_dfs:
            df_app = pd.concat(all_dfs, ignore_index=True)
            final_output = f"ml/data/window_{ws}/{args.category}_{args.app}_ws{ws}.csv"
            df_app.to_csv(final_output, index=False)
            print(f"Đã lưu: {final_output} ({len(df_app)} dòng)")
        
        # Xóa thư mục tạm
        temp_dir.rmdir()

if __name__ == "__main__":
    main()
