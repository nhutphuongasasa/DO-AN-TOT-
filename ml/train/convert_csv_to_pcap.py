import argparse
from pathlib import Path
import pandas as pd
from scapy.all import IP, TCP, UDP, PcapWriter

def convert(csv_path: Path, output_path: Path):
    print(f"Đọc {csv_path}...")
    df = pd.read_csv(csv_path)
    
    cols = {}
    for alias, target in [
        (["time", "timestamp"], "ts"),
        (["src", "src_ip"], "src"),
        (["dst", "dst_ip"], "dst"),
        (["src_port"], "sport"),
        (["dst_port"], "dport"),
        (["protocol", "proto"], "proto"),
        (["size", "packet_length"], "size"),
    ]:
        for a in alias:
            if a in df.columns:
                cols[target] = a
                break

    df = df.sort_values(cols["ts"]).reset_index(drop=True)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    writer = PcapWriter(str(output_path), append=False, sync=True)
    written = 0

    for _, row in df.iterrows():
        try:
            src = str(row[cols["src"]])
            dst = str(row[cols["dst"]])
            sport = int(row[cols["sport"]])
            dport = int(row[cols["dport"]])
            
            proto_val = str(row[cols["proto"]]).upper()
            size = int(row[cols["size"]])

            # Bắt đầu từ lớp IP (không dùng Ether để tránh lỗi MAC)
            if proto_val in ("6", "TCP"):
                pkt = IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=0x10)
            elif proto_val in ("17", "UDP"):
                pkt = IP(src=src, dst=dst) / UDP(sport=sport, dport=dport)
            else:
                continue

            writer.write_packet(pkt, wirelen=size)
            written += 1
        except Exception:
            continue

    writer.close()
    print(f"✅ Đã ghi {written:,} gói → {output_path}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--csv", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    convert(Path(args.csv), Path(args.output))
