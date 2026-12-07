#!/usr/bin/env python3
"""sni_clean.py — tách app/background/noise theo SNI (chỉ TLS field).
tshark 4.x tự giải mã QUIC Initial nên vẫn bắt SNI từ TikTok/YouTube."""
import csv, re, subprocess, sys
from collections import Counter
from pathlib import Path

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
}
MEDIA_UDP_PORTS = {"meet": "3478,19302-19309", "zoom": "8801-8810"}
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

def run(args):
    r = subprocess.run(args, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"tshark lỗi: {r.stderr.strip()[:300]}")
    return r.stdout

def app_pattern(app):
    doms = "|".join(re.escape(d) for d in APP_DOMAINS[app])
    return re.compile(rf"(^|\.)({doms})$", re.IGNORECASE)

def main():
    if len(sys.argv) < 2:
        print(__doc__); sys.exit(1)
    out = Path(sys.argv[1]).expanduser()
    dirs = sys.argv[2:] if len(sys.argv) > 2 else ["captures/cleaned", "captures/new"]
    for sub in ("app", "background", "noise"):
        (out / sub).mkdir(parents=True, exist_ok=True)
    jobs, seen = [], set()
    for d in dirs:
        for p in sorted(list(Path(d).expanduser().rglob("*.pcap"))
                        + list(Path(d).expanduser().rglob("*.pcapng"))):
            base = re.sub(r"_ip$", "", p.stem)
            if base in seen: continue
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
        pat = app_pattern(app)

        try:
            txt = run([
                "tshark", "-r", str(pcap),
                "-Y", "tls.handshake.type == 1",
                "-T", "fields",
                "-e", "tcp.stream", "-e", "udp.stream",
                "-e", "tls.handshake.extensions_server_name",
                "-E", "separator=\t",
            ])
        except RuntimeError as e:
            print(f"[LỖI] {pcap.name}: {e}"); continue

        flow_label, flow_domain = {}, {}
        for line in txt.splitlines():
            parts = line.split("\t")
            if len(parts) < 3: continue
            tcp, udp, sni = parts[0], parts[1], parts[2]
            sni = sni.split(",")[0] if sni else ""
            if not sni: continue
            proto, sid = ("tcp", tcp) if tcp else ("udp", udp)
            if not sid: continue
            key = (proto, sid)
            if key in flow_label: continue
            if pat.search(sni):
                flow_label[key] = app
            elif BROWSER_NOISE.search(sni):
                flow_label[key] = "BrowserNoise"
            else:
                flow_label[key] = "Background"
            flow_domain[key] = sni

        if app in MEDIA_UDP_PORTS:
            try:
                mtxt = run([
                    "tshark", "-r", str(pcap),
                    "-Y", f"udp.port in {{{MEDIA_UDP_PORTS[app]}}} && !dns && !tls",
                    "-T", "fields", "-e", "udp.stream", "-E", "separator=\t",
                ])
            except RuntimeError:
                mtxt = ""
            for line in mtxt.splitlines():
                sid = line.strip()
                if sid and ("udp", sid) not in flow_label:
                    flow_label[("udp", sid)] = app
                    flow_domain[("udp", sid)] = f"media_udp_{app}"

        try:
            ftxt = run([
                "tshark", "-r", str(pcap), "-T", "fields",
                "-e", "tcp.stream", "-e", "udp.stream", "-E", "separator=\t",
            ])
        except RuntimeError as e:
            print(f"[LỖI] {pcap.name}: {e}"); continue
        pkt_count = Counter()
        for line in ftxt.splitlines():
            parts = (line.split("\t") + ["", ""])[:2]
            tcp, udp = parts
            proto, sid = ("tcp", tcp) if tcp else ("udp", udp)
            if sid: pkt_count[(proto, sid)] += 1

        cnt = Counter()
        for (proto, sid), label in flow_label.items():
            if pkt_count[(proto, sid)] < MIN_PKTS: continue
            sub = "app" if label == app else ("noise" if label == "BrowserNoise" else "background")
            fname = f"{base}__{proto}{sid}.pcap"
            dst = out / sub / fname
            if dst.exists(): continue
            try:
                run(["tshark", "-r", str(pcap), "-Y", f"{proto}.stream=={sid}",
                     "-F", "pcap", "-w", str(dst)])
            except RuntimeError:
                continue
            cnt[sub] += 1
            rows.append([pcap.name, base, app, proto, sid,
                         flow_domain.get((proto, sid), ""), label])
        summary.append([base, app, pcap.parent.name,
                        cnt["app"], cnt["background"], cnt["noise"]])
        print(f"[{app}] {base} ({pcap.parent.name}): "
              f"app={cnt['app']} nền={cnt['background']} noise={cnt['noise']}")

    with open(out / "flow_labels.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["source_file","session","source_app","proto","stream","domain","label"])
        w.writerows(rows)
    with open(out / "summary.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["session","app","from_dir","app_flows","bg_flows","noise_flows"])
        w.writerows(summary)
    print("\n=== TỔNG THEO APP ===")
    agg = {}
    for _, app, _, a, b, n in summary:
        s = agg.setdefault(app, [0,0,0,0])
        s[0]+=1; s[1]+=a; s[2]+=b; s[3]+=n
    print(f"{'app':10s} {'phiên':>6s} {'app':>7s} {'nền':>7s} {'noise':>7s}")
    for app,(ns,a,b,n) in sorted(agg.items()):
        print(f"{app:10s} {ns:6d} {a:7d} {b:7d} {n:7d}")

if __name__ == "__main__":
    main()
