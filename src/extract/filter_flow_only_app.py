#!/usr/bin/env python3
"""
Loc sach flow nhieu + gan nhan tu dong cho thu muc pcap.

Chay:
    python filter_and_label.py                       # mac dinh captures/new -> dataset/
    python filter_and_label.py --input captures/new --out dataset --min-pkts 5

Dau ra (trong thu muc --out):
    dataset_cleaned_auto.csv   59 feature + Label        (dung de train, tuong thich file cu)
    dataset_cleaned_audit.csv  cung so dong, them cot    (de kiem tra, KHONG dua vao model)
                               source_file, src/dst ip, port, sni, ndpi_app, match_type
    filter_report.csv          moi file giu lai bao nhieu flow
"""
import argparse
import glob
import ipaddress
import os
import re
import sys

import pandas as pd
from nfstream import NFStreamer

# ======================================================================
# 1. TEN MIEN CUA TUNG APP  (khop theo: sni == d  hoac  sni.endswith("." + d))
# ======================================================================
APP_DOMAINS = {
    "youtube": ["youtube.com", "googlevideo.com", "ytimg.com", "ggpht.com",
                "youtube-nocookie.com", "youtubei.googleapis.com", "youtu.be"],
    "meet": ["meet.google.com", "meetings.clients6.google.com",
             "meet.googleapis.com", "hangouts.google.com"],
    "zoom": ["zoom.us", "zoom.com", "zoomgov.com", "zmcdn.net"],
    "facebook": ["facebook.com", "fbcdn.net", "fb.com", "fbsbx.com",
                 "facebook.net", "messenger.com"],
    "instagram": ["instagram.com", "cdninstagram.com", "fbcdn.net",
                  "facebook.com", "fbsbx.com"],
    "reels": ["instagram.com", "cdninstagram.com", "fbcdn.net",
              "facebook.com", "fbsbx.com"],
    "tiktok": ["tiktok.com", "tiktokv.com", "tiktokcdn.com", "tiktokcdn-us.com",
               "tiktokcdn-eu.com", "byteoversea.com", "ibytedtos.com",
               "ibyteimg.com", "byteimg.com", "muscdn.com", "musical.ly",
               "bytedance.com", "ttwstatic.com"],
    "zalo": ["zalo.me", "zaloapp.com", "zdn.vn", "zadn.vn", "zalo.vn"],
    "telegram": ["telegram.org", "t.me", "telegram.me", "cdn-telegram.org",
                 "telesco.pe", "telegra.ph"],
    "twitch": ["twitch.tv", "ttvnw.net", "jtvnw.net", "twitchcdn.net",
               "twitchsvc.net", "twitch.map.fastly.net"],
    "chatgpt": ["chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com"],
    "claude": ["claude.ai", "anthropic.com", "claudeusercontent.com"],
    "gemini": ["gemini.google.com", "bard.google.com",
               "generativelanguage.googleapis.com",
               "alkalimakersuite-pa.clients6.google.com",
               "waa-pa.clients6.google.com"],
}

# Tu khoa trong ten ung dung do nDPI nhan dien (chi dung khi flow KHONG co SNI)
NDPI_HINTS = {
    "youtube": ["youtube"],
    "meet": ["googlemeet", "hangout"],
    "zoom": ["zoom"],
    "facebook": ["facebook"],
    "instagram": ["instagram"],
    "reels": ["instagram"],
    "tiktok": ["tiktok"],
    "zalo": ["zalo"],
    "telegram": ["telegram"],
    "twitch": ["twitch"],
    "chatgpt": ["openai", "chatgpt"],
    "claude": ["anthropic", "claude"],
    "gemini": ["gemini"],
}

# Dai IP cua app (cho flow khong co SNI, vd Telegram MTProto, Zoom media).
# Nen kiem tra lai bang Wireshark/whois voi du lieu cua ban.
APP_IP_RANGES = {
    "telegram": ["149.154.160.0/20", "91.108.4.0/22", "91.108.8.0/22",
                 "91.108.12.0/22", "91.108.16.0/22", "91.108.56.0/22",
                 "95.161.64.0/20", "185.76.151.0/24"],
    "zoom": ["170.114.0.0/16", "149.137.0.0/16", "144.195.0.0/16",
             "64.211.144.0/20"],
}

# App co media chay UDP khong SNI: giu them flow UDP du lon, khong SNI
UDP_MEDIA_APPS = {"meet", "zoom", "telegram", "zalo"}
UDP_MEDIA_MIN_PKTS = 30

# ======================================================================
# 2. QUY TAC LOAI RAC
# ======================================================================
NOISE_PORTS = {53, 67, 68, 123, 137, 138, 853, 1900, 5353, 5355}
NOISE_NDPI = ["dns", "ntp", "dhcp", "mdns", "ssdp", "netbios", "llmnr",
              "igmp", "icmp", "ws-discovery"]

# ======================================================================
# 3. 59 FEATURE (giu nguyen thu tu file cu)
# ======================================================================
# Danh sách các cột Metadata (Không đưa vào Train)
DROP_COLS = ['Label', 'src_ip', 'dst_ip', 'src_port', 'dst_port', 
             'protocol', 'timestamp', 'source_file', 'sni', 'ndpi_app', 'match_type']

META_COLS = ["source_file", "src_ip", "dst_ip", "src_port", "dst_port",
             "sni", "ndpi_app", "match_type"]


# ======================================================================
# 4. HAM PHU TRO
# ======================================================================
def guess_app(filename):
    """youtube_1.pcap -> youtube ; zalo10.pcap -> zalo ; reels_ns_... -> reels
    Lay phan chu cai o dau ten file, nen 'reels' khong bi nham thanh 'instagram'."""
    m = re.match(r"[a-z]+", filename.lower())
    if m and m.group(0) in APP_DOMAINS:
        return m.group(0)
    return None


def match_domain(sni, domains):
    if not sni:
        return False
    return any(sni == d or sni.endswith("." + d) for d in domains)


def is_local(ip_str):
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    return (ip.is_multicast or ip.is_private or ip.is_link_local or ip.is_loopback
            or ip.is_unspecified or ip.is_reserved)


def make_ip_checker(app):
    nets = [ipaddress.ip_network(n) for n in APP_IP_RANGES.get(app, [])]
    cache = {}

    def check(ip_str):
        if ip_str in cache:
            return cache[ip_str]
        try:
            ip = ipaddress.ip_address(ip_str)
            res = any(ip.version == n.version and ip in n for n in nets)
        except ValueError:
            res = False
        cache[ip_str] = res
        return res

    return check


# ======================================================================
# 5. LOC 1 FILE PCAP
# ======================================================================
def process_pcap(pcap_path):
    filename = os.path.basename(pcap_path)
    app = guess_app(filename)
    if app is None:
        print(f"⚠️  Bo qua (khong doan duoc app): {filename}")
        return None, None

    print(f"⏳ {filename}  (app: {app})")
    try:
        streamer = NFStreamer(source=pcap_path, statistical_analysis=True,
                        n_dissections=20)
        df = streamer.to_pandas()
    except Exception as e:
        print(f"   ❌ Loi doc file: {e}")
        return None, {"file": filename, "app": app, "total": 0, "kept": 0}
        
    # Kiểm tra nếu file bị lỗi/rỗng không đọc được
    if df is None or len(df) == 0:
        print(f"   ❌ File rỗng hoặc lỗi: {filename}")
        return None, {"file": filename, "app": app, "total": 0, "kept": 0}

    total = len(df)
    if total == 0:
        print("   -> File rong.")
        return pd.DataFrame(), {"file": filename, "app": app, "total": 0, "kept": 0}

    df["sni"] = df["requested_server_name"].astype(str).fillna("").str.lower()
    df["ndpi_app"] = df["application_name"].fillna("").astype(str)
    ndpi_l = df["ndpi_app"].str.lower()

    # --- Buoc 1: bo rac chung (khong lien quan app) ---
    keep = df["protocol"].isin([6, 17])                                  # chi TCP/UDP
    keep &= ~df["src_port"].isin(NOISE_PORTS) & ~df["dst_port"].isin(NOISE_PORTS)
    keep &= ~df["dst_ip"].apply(is_local)                                # LAN/multicast/broadcast
    keep &= df["bidirectional_packets"] >= MIN_PKTS                      # flow qua ngan
    noise_ndpi = ndpi_l.apply(lambda s: any(k in s for k in NOISE_NDPI))
    keep &= ~noise_ndpi
    df = df[keep].copy()
    ndpi_l = df["ndpi_app"].str.lower()
    if df.empty:
        print("   -> Het sach sau buoc loai rac.")
        return pd.DataFrame(), {"file": filename, "app": app, "total": total, "kept": 0}

    # --- Buoc 2: flow chac chan thuoc app ---
    sni_match = df["sni"].apply(lambda s: match_domain(s, APP_DOMAINS[app]))
    ndpi_match = (df["sni"] == "") & ndpi_l.apply(
        lambda s: any(h in s for h in NDPI_HINTS[app]))
    strong = sni_match | ndpi_match

    # --- Buoc 3: flow khong SNI nhung "ke can" flow chac chan ---
    server_ips = set(df.loc[strong, "dst_ip"])
    in_range = make_ip_checker(app)
    no_sni = (df["sni"] == "") & ~strong
    weak_ip = no_sni & (df["dst_ip"].isin(server_ips) | df["dst_ip"].apply(in_range))

    weak_udp = pd.Series(False, index=df.index)
    if app in UDP_MEDIA_APPS:
        weak_udp = (no_sni & ~weak_ip & (df["protocol"] == 17)
                    & (df["bidirectional_packets"] >= UDP_MEDIA_MIN_PKTS))

    df["match_type"] = ""
    df.loc[weak_udp, "match_type"] = "udp_media"
    df.loc[weak_ip, "match_type"] = "same_ip"
    df.loc[ndpi_match, "match_type"] = "ndpi"
    df.loc[sni_match, "match_type"] = "sni"

    out = df[strong | weak_ip | weak_udp].copy()
    out["Label"] = app
    out["source_file"] = filename

    stat = {
        "file": filename, "app": app, "total": total, "kept": len(out),
        "sni": int((out["match_type"] == "sni").sum()),
        "ndpi": int((out["match_type"] == "ndpi").sum()),
        "same_ip": int((out["match_type"] == "same_ip").sum()),
        "udp_media": int((out["match_type"] == "udp_media").sum()),
    }
    print(f"   -> giu {len(out)}/{total} flows "
          f"(sni={stat['sni']}, ndpi={stat['ndpi']}, "
          f"same_ip={stat['same_ip']}, udp_media={stat['udp_media']})")
    return out, stat


# ======================================================================
# 6. MAIN
# ======================================================================
if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", default="captures/new")
    ap.add_argument("--out", default="dataset")
    ap.add_argument("--min-pkts", type=int, default=5,
                    help="bo flow co it hon N packet (mac dinh 5)")
    args = ap.parse_args()
    MIN_PKTS = args.min_pkts

    files = sorted(glob.glob(os.path.join(args.input, "*.pcap"))
                   + glob.glob(os.path.join(args.input, "*.pcapng")))
    if not files:
        sys.exit(f"❌ Khong tim thay file pcap nao trong {args.input}/")

    print(f"🚀 Loc + gan nhan {len(files)} file...\n")
    parts, stats = [], []
    for f in files:
        out, st = process_pcap(f)
        if st:
            stats.append(st)
        if out is not None and len(out):
            parts.append(out)

    if not parts:
        sys.exit("❌ Khong co flow nao duoc giu lai.")

    os.makedirs(args.out, exist_ok=True)
    
    # LƯU TỪNG FILE RIÊNG BIỆT (100 pcap -> 100 csv)
    print("\n💾 Đang lưu từng file CSV riêng biệt...")
    for df_part in parts:
        # Lấy tên file gốc (vd: youtube_1.pcap) đổi đuôi thành .csv
        source_name = df_part['source_file'].iloc[0]
        csv_name = source_name.replace('.pcap', '.csv').replace('.pcapng', '.csv')
        out_path = os.path.join(args.out, csv_name)
        
        # Chỉ lưu 59 features + Label (không lưu cột rác)
        valid_cols = [c for c in df_part.columns if c not in DROP_COLS]
        df_part[valid_cols + ["Label"]].to_csv(out_path, index=False)
        print(f"   -> Đã lưu: {csv_name} ({len(df_part)} flows)")

    # Vẫn lưu 1 file tổng gộp (để sau này bạn tiện mang đi Train AI)
    full = pd.concat(parts, ignore_index=True)
    train_path = os.path.join(args.out, "dataset_cleaned_auto.csv")
    valid_cols = [c for c in full.columns if c not in DROP_COLS]
    full[valid_cols + ["Label"]].to_csv(train_path, index=False)
    # Lưu file báo cáo thống kê
    report_path = os.path.join(args.out, "filter_report.csv")
    pd.DataFrame(stats).to_csv(report_path, index=False)

    print("\n" + "=" * 60)
    print(f"✅ Xong! {len(full)} flows sach")
    print(f"   Train : {train_path}")
    print(f"   Report: {report_path}")
    print("\nPhan bo nhan:")
    print(full["Label"].value_counts())
    print("\nFile giu lai it nhat (nen kiem tra):")
    rp = pd.DataFrame(stats)
    rp["ratio"] = (rp["kept"] / rp["total"].clip(lower=1)).round(3)
    print(rp.sort_values("kept").head(10)[["file", "total", "kept", "ratio"]]
          .to_string(index=False))
    print("=" * 60)