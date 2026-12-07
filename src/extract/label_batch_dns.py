#!/usr/bin/env python3
"""label_batch_dns.py — tách flow từ batch bằng DNS (xử lý CNAME)."""
import csv, re, subprocess, sys
from collections import Counter, defaultdict
from pathlib import Path

APP_DOMAINS = {
    "chatgpt":  ["chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com"],
    "claude":   ["claude.ai", "claude.com", "anthropic.com", "claudeusercontent.com"],
    "gemini":   ["gemini.google.com", "bard.google.com", "gemini.gstatic.com"],
    "youtube":  ["youtube.com", "googlevideo.com", "ytimg.com", "ggpht.com"],
    "tiktok":   ["tiktok.com", "tiktokcdn.com", "tiktokcdn-us.com", "tiktokv.com",
                 "ttwstatic.com", "byteoversea.com", "ibytedtos.com"],
    "facebook": ["facebook.com", "facebook.net", "fbcdn.net", "fbsbx.com"],
    "instagram": ["instagram.com", "cdninstagram.com", "fbcdn.net"],
    "reels":    ["instagram.com", "cdninstagram.com", "facebook.com"],
    "twitch":   ["twitch.tv", "ttvnw.net", "jtvnw.net", "twitchcdn.net",
                 "twitchsvc.net", "live-video.net", "twitch.a2z.com"],
    "meet":     ["meet.google.com", "meet.googleapis.com"],
    "zoom":     ["zoom.us", "zoom.com", "zoomgov.com"],
}
BROWSER_NOISE = re.compile(
    r"(^|\.)(mozilla\.org|mozilla\.net|mozilla\.com|firefox\.com|"
    r"ciscobinary\.openh264\.org|update\.googleapis\.com|dl\.google\.com|"
    r"edgedl\.me\.gvt1\.com|bing\.com|edge\.microsoft\.com|msn\.com|"
    r"events\.data\.microsoft\.com|dns\.google)$", re.IGNORECASE)
MIN_PKTS = 20

def run(args):
    r = subprocess.run(args, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(r.stderr.strip()[:300])
    return r.stdout

def app_pattern(app):
    doms = "|".join(re.escape(d) for d in APP_DOMAINS[app])
    return re.compile(rf"(^|\.)({doms})$", re.IGNORECASE)

def to_ranges(frames):
    nums = sorted(int(f) for f in frames)
    out, start, prev = [], nums[0], nums[0]
    for n in nums[1:]:
        if n == prev + 1:
            prev = n
        else:
            out.append(f"{start}-{prev}" if start != prev else str(start))
            start = prev = n
    out.append(f"{start}-{prev}" if start != prev else str(start))
    return " ".join(out)

def dns_maps(pcap):
    txt = run(["tshark", "-r", str(pcap), "-Y", "dns.flags.response==1",
               "-T", "fields", "-e", "dns.qry.name", "-e", "dns.cname",
               "-e", "dns.a", "-E", "separator=\t"])
    ip2dom, cname2dom = {}, {}
    for line in txt.splitlines():
        parts = (line.split("\t") + ["", "", ""])[:3]
        qry, cname, a = parts[0].strip(), parts[1].strip(), parts[2].strip()
        if not qry: continue
        if cname:
            for c in cname.split(","):
                c = c.strip()
                if c: cname2dom[c] = qry
        if a:
            for ip in a.split(","):
                ip = ip.strip()
                if ip: ip2dom[ip] = qry
    return ip2dom, cname2dom

def resolve_domain(ip, ip2dom, cname2dom):
    d = ip2dom.get(ip)
    if d: return d
    for cname, dom in cname2dom.items():
        if dom and ip2dom.get(cname) == dom:
            return dom
    return None

def main():
    if len(sys.argv) < 3:
        print("Usage: label_batch_dns.py OUT PCAP1 [PCAP2 ...]"); sys.exit(1)
    out = Path(sys.argv[1]).expanduser()
    for sub in ("app", "background", "noise"):
        (out / sub).mkdir(parents=True, exist_ok=True)
    rows, summary = [], []
    for pcap in sys.argv[2:]:
        p = Path(pcap).expanduser()
        base = re.sub(r"_ip$", "", p.stem)
        app = next((a for a in APP_DOMAINS if a in base.lower()), None)
        if app is None:
            print(f"[bỏ qua] {p.name}: không đoán được app"); continue
        pat = app_pattern(app)
        try:
            ip2dom, cname2dom = dns_maps(p)
        except RuntimeError as e:
            print(f"[LỖI] {p.name}: {e}"); continue
        print(f"[{app}] {p.name}: DNS ip={len(ip2dom)} cname={len(cname2dom)}")
        try:
            txt = run(["tshark", "-r", str(p), "-T", "fields",
                       "-e", "ip.src", "-e", "ip.dst",
                       "-e", "tcp.srcport", "-e", "tcp.dstport",
                       "-e", "udp.srcport", "-e", "udp.dstport",
                       "-e", "frame.number"])
        except RuntimeError as e:
            print(f"[LỖI] {p.name}: {e}"); continue
        flows = defaultdict(list)
        flow_ipdst = {}
        for line in txt.splitlines():
            parts = line.split("\t")
            if len(parts) < 7: continue
            src, dst, ts, td, us, ud, fr = parts[:7]
            if not fr: continue
            sport = ts or us; dport = td or ud
            proto = "tcp" if ts else "udp"
            key = f"{src}-{dst}-{sport}-{dport}-{proto}"
            flows[key].append(fr)
            flow_ipdst[key] = dst
        cnt = Counter()
        for key, frames in flows.items():
            if len(frames) < MIN_PKTS: continue
            dom = resolve_domain(flow_ipdst[key], ip2dom, cname2dom) or ""
            if BROWSER_NOISE.search(dom):
                sub = "noise"; label = "BrowserNoise"
            elif pat.search(dom):
                sub = "app"; label = app
            else:
                sub = "background"; label = "Background"
            fname = f"{base}__{key}.pcap"
            dst = out / sub / fname
            if dst.exists(): continue
            try:
                subprocess.run(["editcap", "-r", str(p), str(dst)] + to_ranges(frames).split(),
                               capture_output=True)
            except Exception:
                continue
            cnt[sub] += 1
            rows.append([p.name, base, app, key, dom, label])
        summary.append([base, app, p.parent.name, cnt["app"], cnt["background"], cnt["noise"]])
        print(f"[{app}] {base}: app={cnt['app']} nền={cnt['background']} noise={cnt['noise']}")
    with open(out / "flow_labels.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["source_file","session","source_app","5tuple","domain","label"])
        w.writerows(rows)
    print("\n=== TỔNG ===")
    agg = {}
    for _, app, _, a, b, n in summary:
        s = agg.setdefault(app, [0,0,0,0]); s[0]+=1; s[1]+=a; s[2]+=b; s[3]+=n
    for app,(ns,a,b,n) in sorted(agg.items()):
        print(f"{app:10s} phiên={ns} app={a} nền={b} noise={n}")

if __name__ == "__main__":
    main()
