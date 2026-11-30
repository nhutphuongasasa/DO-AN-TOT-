#!/usr/bin/env python3
"""
capture_live.py
Capture traffic cho một app cụ thể, dùng tcpdump (ổn định hơn Scapy trên WiFi).
Payload được giữ nguyên (tcpdump không cắt payload), nhưng pipeline của bạn
chỉ đọc header nên không ảnh hưởng.

Cách dùng:
  sudo .venv/bin/python scripts/capture_live.py \
    --interface wlp62s0 \
    --app claude \
    --duration 300
"""

import argparse
import json
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

APP_CATEGORIES = {
    # Generative AI
    "chatgpt": "Generative_AI",
    "gemini": "Generative_AI",
    "claude": "Generative_AI",
    "copilot": "Generative_AI",
    # Music
    "spotify": "Music",
    # Social
    "facebook": "Social_Network",
    # Video
    "tiktok": "Video_Short_Social",
    "youtube": "Video_Short_Social",
    # Unclassified
    "discord": "Social_Network",
    "netflix": "Video_Streaming",
    "google-meet": "Video_Conference",
    "zoom": "Video_Conference",
    "twitch": "Video_Streaming",
    "other-web": "Unclassified",
    "other-idle": "Unclassified",
}


def next_filename(directory, app):
    indexes = []
    for path in directory.glob(f"{app}_*.pcap"):
        suffix = path.stem.removeprefix(f"{app}_")
        if suffix.isdigit():
            indexes.append(int(suffix))
    return max(indexes, default=0) + 1


def format_time(seconds):
    seconds = max(0, int(seconds))
    minutes, seconds = divmod(seconds, 60)
    hours, minutes = divmod(minutes, 60)
    if hours:
        return f"{hours:02d}:{minutes:02d}:{seconds:02d}"
    return f"{minutes:02d}:{seconds:02d}"


def main():
    parser = argparse.ArgumentParser(description="Edge AI - Live PCAP Collector (tcpdump)")
    parser.add_argument("--interface", required=True)
    parser.add_argument("--app", required=True, choices=APP_CATEGORIES.keys())
    parser.add_argument("--device-id", default="device-001")
    parser.add_argument("--duration", type=int, default=1800)
    args = parser.parse_args()

    if args.duration <= 0:
        parser.error("--duration must be greater than 0")

    app = args.app
    category = APP_CATEGORIES[app]

    # Thư mục PCAP
    pcap_dir = Path("captures") / "sorted_by_category" / category / app
    pcap_dir.mkdir(parents=True, exist_ok=True)

    # Thư mục metadata
    metadata_dir = Path("captures") / "metadata" / category / app
    metadata_dir.mkdir(parents=True, exist_ok=True)

    index = next_filename(pcap_dir, app)
    filename = f"{app}_{index:03d}"
    pcap_path = pcap_dir / f"{filename}.pcap"
    session_path = metadata_dir / f"{filename}_session.json"

    started_iso = datetime.now(timezone.utc).isoformat()
    started_at = time.monotonic()

    print("=" * 68)
    print("              EDGE AI - LIVE PCAP COLLECTOR (tcpdump)")
    print("=" * 68)
    print(f" APPLICATION   : {app}")
    print(f" CATEGORY      : {category}")
    print(f" INTERFACE     : {args.interface}")
    print(f" DURATION      : {format_time(args.duration)}")
    print(f" PCAP          : {pcap_path}")
    print("=" * 68)
    print(f">>> Mở {app} và chat trong lúc capture <<<")
    print("=" * 68, flush=True)

    # Chạy tcpdump
    cmd = [
        "tcpdump", "-i", args.interface,
        "-w", str(pcap_path),
        "-nn", "-s", "0", "-U",
        "port", "443",
    ]

    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

    # Đợi duration giây, cập nhật tiến trình
    try:
        while True:
            elapsed = time.monotonic() - started_at
            if elapsed >= args.duration:
                break
            # Kiểm tra tcpdump còn chạy không
            if proc.poll() is not None:
                err = proc.stderr.read().decode(errors="ignore")
                print(f"\n[LỖI] tcpdump dừng: {err}")
                break
            # In tiến trình mỗi 10 giây
            if int(elapsed) % 10 == 0:
                try:
                    size = pcap_path.stat().st_size
                except OSError:
                    size = 0
                print(f"\rElapsed: {format_time(elapsed)} | PCAP: {size/1048576:.2f} MB", end="", flush=True)
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[!] Người dùng dừng.")

    # Dừng tcpdump
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()

    ended_at = time.monotonic()
    duration_actual = round(ended_at - started_at, 3)

    # Đếm packet
    try:
        result = subprocess.run(
            ["tshark", "-r", str(pcap_path)],
            capture_output=True, text=True, timeout=60
        )
        packets = len(result.stdout.strip().split("\n")) if result.stdout.strip() else 0
    except Exception:
        packets = 0

    try:
        pcap_size = pcap_path.stat().st_size
    except OSError:
        pcap_size = 0

    # Lưu metadata
    session = {
        "session_id": filename,
        "label": app,
        "application": app,
        "category": category,
        "device_id": args.device_id,
        "interface": args.interface,
        "capture_format": "pcap",
        "started_at": started_iso,
        "duration_seconds": duration_actual,
        "pcap_file": str(pcap_path),
        "packets_written": packets,
        "pcap_file_size": pcap_size,
        "status": "completed",
    }
    with session_path.open("w", encoding="utf-8") as f:
        json.dump(session, f, indent=2, ensure_ascii=False)

    print("\n" + "=" * 68)
    print("                    CAPTURE FINISHED")
    print("=" * 68)
    print(f" STATUS        : COMPLETED")
    print(f" APPLICATION   : {app}")
    print(f" CATEGORY      : {category}")
    print(f" DURATION      : {format_time(duration_actual)}")
    print(f" PACKETS       : {packets:,}")
    print(f" PCAP SIZE     : {pcap_size/1048576:.2f} MB")
    print(f" PCAP          : {pcap_path}")
    print(f" METADATA      : {session_path}")
    print("=" * 68)


if __name__ == "__main__":
    main()