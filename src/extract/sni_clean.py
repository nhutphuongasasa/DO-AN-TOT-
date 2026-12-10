#!/usr/bin/env python3
"""sni_clean_v3.py — tách app/background/noise/unknown theo SNI + IP Telegram.

Đã sửa so với v2:
  1. Cắt flow bằng tshark -Y stream== (bỏ editcap -r frame range sai cú pháp).
  2. is_headerless chỉ dùng tshark ip/ipv6 (bỏ code chết capinfos).
  3. make_rawip: bỏ fallback -T ether, báo lỗi nếu convert xong vẫn không có IP.
  4. is_telegram_ip: precompile ip_network 1 lần.
  5. Hỗ trợ IPv6 cho Telegram (ipv6.src / ipv6.dst).
"""
import csv, ipaddress, os, re, subprocess, sys, tempfile
from collections import Counter
from pathlib import Path

# ---------------- CẤU HÌNH ----------------
APP_DOMAINS = {
    "chatgpt":  ["chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com"],
    "claude":   ["claude.ai", "claude.com", "anthropic.com", "claudeusercontent.com"],
    "gemini":   ["gemini.google.com", "bard.google.com", "gemini.gstatic.com",
                 "geminiweb-pa.clients6.google.com"],
    "youtube":  ["youtube.com", "googlevideo.com", "ytimg.com", "ggpht.com",
                 "youtube-nocookie.com"],
    "tiktok":   ["tiktok.com", "tiktokcdn.com", "tiktokcdn-us.com", "tiktokv.com",
                 "ttwstatic.com", "byteoversea.com", "ibytedtos.com"],
    "facebook": ["facebook.com", "facebook.net", "fbcdn.net", "fbsbx.com"],
    "instagram": ["instagram.com", "cdninstagram.com", "fbcdn.net", "facebook.com",
                  "facebook.net", "fbsbx.com"],
    "reels":    ["instagram.com", "cdninstagram.com", "facebook.com", "facebook.net",
                 "fbcdn.net", "fbsbx.com"],
    "twitch":   ["twitch.tv", "ttvnw.net", "jtvnw.net", "twitchcdn.net",
                 "twitchsvc.net", "live-video.net", "twitch.a2z.com"],
    "meet":     ["meet.google.com", "meet.googleapis.com",
                 "hangouts.clients6.google.com", "signaler-pa.clients6.google.com"],
    "zoom":     ["zoom.us", "zoom.com", "zoomgov.com"],
    "telegram": ["telegram.org", "telegram.me", "t.me", "telegram-cdn.org",
                 "cdn-telegram.org"],
    "zalo":     ["zalo.me", "zaloapp.com", "zadn.vn", "zalo.vn", "zalo.com.vn"],
}

MEDIA_UDP_PORTS = {"meet": "3478,19302-19309", "zoom": "8801-8810"}

# ⚠️ Danh sách này từ trí nhớ — hãy đối chiếu core.telegram.org/resources/cidr.txt
TELEGRAM_NETS = [
    "149.154.160.0/20", "91.108.4.0/22", "91.108.8.0/22",
    "91.108.12.0/22", "91.108.16.0/22", "91.108.20.0/22",
    "91.108.56.0/22", "91.105.192.0/23", "185.76.151.0/24",
    "95.161.64.0/20",
    # IPv6 (bổ sung — cần đối chiếu file chính thức)
    "2001:b28:f23d::/48", "2001:b28:f23f::/48", "2001:67c:4e8::/48",
]
TG_NETS = [ipaddress.ip_network(n) for n in TELEGRAM_NETS]

BROWSER_NOISE = re.compile(
    r"(^|\.)(mozilla\.org|mozilla\.net|mozilla\.com|mozgcp\.net|firefox\.com|"
    r"mozilla-ohttp\.fastly-edge\.com|safebrowsing\.googleapis\.com|"
    r"ciscobinary\.openh264\.org|update\.googleapis\.com|dl\.google\.com|"
    r"edgedl\.me\.gvt1\.com|bing\.com|edge\.microsoft\.com|msn\.com|"
    r"events\.data\.microsoft\.com|dns\.google)$", re.IGNORECASE)

SKIP_FILES = re.compile(
    r"^(test_ai1|zoom_ns_1205_0934_mt[1-5]|gemini_ns_1204_1825_gm1|"
    r"claude_ns_1204_1743_cl2|claude_ns_1204_1743_cl1)$", re.IGNORECASE)

MIN_SIZE_MB = 0.5
MIN_PKTS = 20
SUBS = ("app", "background", "noise", "unknown")


# ---------------- HELPERS ----------------
def run(args, check=True):
    r = subprocess.run(args, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"{args[0]} lỗi: {r.stderr.strip()[:300]}")
    return r


def is_headerless(pcap: Path) -> bool:
    """True nếu file không có bất kỳ gói IP/IPv6 nào (eth->data)."""
    try:
        out = run(["tshark", "-r", str(pcap), "-Y", "ip or ipv6", "-c", "1",
                   "-T", "fields", "-e", "frame.number"]).stdout.strip()
        return out == ""
    except RuntimeError:
        return True


def make_rawip(pcap: Path) -> Path:
    """Convert eth->data sang rawip. Báo lỗi nếu convert xong vẫn không có IP."""
    tmpdir = Path(tempfile.gettempdir()) / "sni_clean_rawip"
    tmpdir.mkdir(exist_ok=True)
    out = tmpdir / f"{pcap.stem}__rawip.pcap"
    if not out.exists():
        r = run(["editcap", "-F", "pcap", "-T", "rawip",
                 str(pcap), str(out)], check=False)
        if r.returncode != 0 or not out.exists():
            out.unlink(missing_ok=True)
            raise RuntimeError(f"editcap lỗi: {r.stderr[:200]}")
    if is_headerless(out):
        raise RuntimeError(
            "gắn nhãn rawip rồi vẫn không thấy tầng IP — "
            "file có thể không phải raw IP (đã bị cắt mất header?)")
    return out


def app_pattern(app):
    doms = "|".join(re.escape(d) for d in APP_DOMAINS[app])
    return re.compile(rf"(^|\.)({doms})$", re.IGNORECASE)


def is_telegram_ip(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in TG_NETS)


# ---------------- MAIN ----------------
def main():
    if len(sys.argv) < 2:
        print(__doc__); sys.exit(1)
    out = Path(sys.argv[1]).expanduser()
    dirs = sys.argv[2:] if len(sys.argv) > 2 else ["captures/cleaned", "captures/new"]
    for sub in SUBS:
        (out / sub).mkdir(parents=True, exist_ok=True)

    jobs, seen = [], set()
    for d in dirs:
        for p in sorted(list(Path(d).expanduser().rglob("*.pcap"))
                        + list(Path(d).expanduser().rglob("*.pcapng"))):
            base = re.sub(r"_ip$", "", p.stem)
            if base in seen:
                continue
            seen.add(base); jobs.append((base, p))

    print(f"Tổng file pcap: {len(jobs)} (từ {dirs})")
    rows, summary = [], []

    for base, pcap in jobs:
        if SKIP_FILES.match(base):
            print(f"[bỏ qua] {pcap.name}: SKIP_FILES"); continue
        if pcap.stat().st_size / 1048576 < MIN_SIZE_MB:
            print(f"[bỏ qua] {pcap.name}: file nhỏ"); continue
        app = next((a for a in APP_DOMAINS if a in base.lower()), None)
        if app is None:
            print(f"[bỏ qua] {pcap.name}: không đoán được app"); continue

        # --- Tự convert nếu file mất header ---
        work_pcap = pcap
        if False:  # TAT convert rawip
            try:
                work_pcap = make_rawip(pcap)
                print(f"[convert] {pcap.name} -> rawip ({work_pcap.name})")
            except RuntimeError as e:
                print(f"[KHÔNG CỨU ĐƯỢC] {pcap.name}: {e}")
                summary.append([base, app, pcap.parent.name, 0, 0, 0, 0])
                continue

        pat = app_pattern(app)

        # --- 1 LƯỢT ĐỌC: SNI + stream + ip (v4+v6) ---
        try:
            ftxt = run([
                "tshark", "-r", str(work_pcap), "-T", "fields",
                "-e", "tcp.stream", "-e", "udp.stream",
                "-e", "tls.handshake.extensions_server_name",
                "-e", "ip.src", "-e", "ip.dst",
                "-e", "ipv6.src", "-e", "ipv6.dst",
                "-E", "separator=\t",
            ]).stdout
        except RuntimeError as e:
            print(f"[LỖI tshark] {pcap.name}: {e}"); continue

        flow_label, flow_domain = {}, {}
        pkt_count = Counter()

        for line in ftxt.splitlines():
            parts = (line.split("\t") + [""] * 7)[:7]
            tcp, udp, sni, src4, dst4, src6, dst6 = parts
            proto = "tcp" if tcp else ("udp" if udp else None)
            if proto is None:
                continue
            sid = tcp or udp
            if not sid:
                continue
            key = (proto, sid)
            pkt_count[key] += 1

            # Ưu tiên SNI
            sni_first = sni.split(",")[0].strip() if sni else ""
            if sni_first and key not in flow_label:
                if pat.search(sni_first):
                    flow_label[key] = app
                elif BROWSER_NOISE.search(sni_first):
                    flow_label[key] = "BrowserNoise"
                else:
                    flow_label[key] = "Background"
                flow_domain[key] = sni_first

            # Telegram IP (v4 hoặc v6) nếu chưa có nhãn
            if app == "telegram" and key not in flow_label:
                src = src4 or src6
                dst = dst4 or dst6
                if (src and is_telegram_ip(src)) or (dst and is_telegram_ip(dst)):
                    flow_label[key] = app
                    flow_domain[key] = "telegram_ip"

        # --- Media UDP fallback (meet/zoom) ---
        if app in MEDIA_UDP_PORTS:
            try:
                mtxt = run([
                    "tshark", "-r", str(work_pcap),
                    "-Y", f"udp.port in {{{MEDIA_UDP_PORTS[app]}}} && !dns && !tls",
                    "-T", "fields", "-e", "udp.stream", "-E", "separator=\t",
                ]).stdout
            except RuntimeError:
                mtxt = ""
            for line in mtxt.splitlines():
                sid = line.strip()
                if sid and ("udp", sid) not in flow_label:
                    flow_label[("udp", sid)] = app
                    flow_domain[("udp", sid)] = f"media_udp_{app}"

        # --- Phân loại + cắt flow ---
        cnt = Counter()
        for (proto, sid), n_pkts in pkt_count.items():
            if n_pkts < MIN_PKTS:
                continue
            label = flow_label.get((proto, sid), "Unknown")
            if label == "Unknown":
                sub = "unknown"
            elif label == "BrowserNoise":
                sub = "noise"
            elif label == app:
                sub = "app"
            else:
                sub = "background"

            fname = f"{base}__{proto}{sid}.pcap"
            dst = out / sub / fname
            if dst.exists():
                continue

            # Cắt flow bằng tshark (đúng cú pháp, không giới hạn 512 khoảng)
            try:
                run(["tshark", "-r", str(work_pcap), "-Y",
                     f"{proto}.stream=={sid}", "-F", "pcap", "-w", str(dst)])
            except (RuntimeError, OSError):
                continue

            cnt[sub] += 1
            rows.append([pcap.name, base, app, proto, sid,
                         flow_domain.get((proto, sid), ""), label])

        summary.append([base, app, pcap.parent.name,
                        cnt["app"], cnt["background"], cnt["noise"], cnt["unknown"]])
        print(f"[{app}] {base} ({pcap.parent.name}): "
              f"app={cnt['app']} nền={cnt['background']} noise={cnt['noise']} "
              f"unknown={cnt['unknown']}")

    # --- Ghi CSV ---
    with open(out / "flow_labels.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["source_file", "session", "source_app", "proto",
                    "stream", "domain", "label"])
        w.writerows(rows)
    with open(out / "summary.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["session", "app", "from_dir", "app_flows",
                    "bg_flows", "noise_flows", "unknown_flows"])
        w.writerows(summary)

    print("\n=== TỔNG THEO APP ===")
    agg = {}
    for _, app, _, a, b, n, u in summary:
        s = agg.setdefault(app, [0, 0, 0, 0, 0])
        s[0] += 1; s[1] += a; s[2] += b; s[3] += n; s[4] += u
    print(f"{'app':10s} {'phiên':>6s} {'app':>7s} {'nền':>7s} {'noise':>7s} {'unknown':>8s}")
    for app, (ns, a, b, n, u) in sorted(agg.items()):
        print(f"{app:10s} {ns:6d} {a:7d} {b:7d} {n:7d} {u:8d}")

    print(f"\nĐã ghi: {out/'flow_labels.csv'} và {out/'summary.csv'}")


if __name__ == "__main__":
    main()