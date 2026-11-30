"""Đánh giá model trên live pcap, dùng SNI/DNS để LỌC flow thật của app.
Model KHÔNG được nhìn SNI, chỉ nhìn đặc trưng thống kê gói tin."""
import sys, json, socket
from pathlib import Path
from collections import defaultdict
import numpy as np
import lightgbm as lgb
import dpkt

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "common" / "window"))
from packet_window import extract_window_features
from sni_filter import extract_identity, match_label

KNOWN = ['Generative_AI','Social_Network','Video_Conference','Video_Streaming','Video_Short_Social']
MODEL = ROOT / 'ml/train/output_5class_ws20/model_5class.txt'
REPORT = ROOT / 'ml/train/output_5class_ws20/report.json'
CLIP = {'dl_ul_byte_ratio':(0,1e6),'dl_ul_packet_ratio':(0,1e6),
        'quarter_ratio_1':(0,1e6),'quarter_ratio_2':(0,1e6),
        'quarter_ratio_3':(0,1e6),'quarter_ratio_4':(0,1e6),
        'half_ratio_1':(0,1e6),'half_ratio_2':(0,1e6),
        'delta_R':(-1e6,1e6),'streaming_index':(0,1)}

def ip2str(b): return socket.inet_ntoa(b)

def build_sni_map(pcap_file):
    """Đọc pcap, trả về dict: (client_ip, server_ip) -> nhãn thật (từ SNI/DNS)."""
    flows_sni = defaultdict(set)
    with open(pcap_file, 'rb') as f:
        pcap = dpkt.pcap.Reader(f)
        for ts, buf in pcap:
            try:
                eth = dpkt.ethernet.Ethernet(buf)
                ip = eth.data
                if not isinstance(ip, dpkt.ip.IP): continue
                sni, ip_dst = extract_identity(ip)
                if not sni: continue
                label = match_label(sni)
                if not label: continue
                src = ip2str(ip.src); dst = ip2str(ip.dst)
                flows_sni[(src, dst)].add(label)
                flows_sni[(dst, src)].add(label)
            except Exception:
                continue
    return flows_sni

def collect_flows(pcap_file, min_packets=10):
    flows = defaultdict(list)
    with open(pcap_file, 'rb') as f:
        pcap = dpkt.pcap.Reader(f)
        for ts, buf in pcap:
            try:
                eth = dpkt.ethernet.Ethernet(buf)
                ip = eth.data
                if not isinstance(ip, dpkt.ip.IP): continue
                tcp = ip.data
                if not isinstance(tcp, dpkt.tcp.TCP): continue
                key = (ip2str(ip.src), tcp.sport, ip2str(ip.dst), tcp.dport)
                flows[key].append((ts, bytes(ip)))
            except Exception:
                continue
    return {k: v for k, v in flows.items() if len(v) >= min_packets}

def evaluate(pcap_file):
    print(f'\n=== Đánh giá: {pcap_file} ===')
    sni_map = build_sni_map(pcap_file)
    flows = collect_flows(pcap_file)
    print(f'Tổng flow đủ dài: {len(flows)}')
    print(f'Flow có SNI khớp rule: {sum(1 for k in flows if (k[0],k[2]) in sni_map or (k[2],k[0]) in sni_map)}')

    booster = lgb.Booster(model_file=str(MODEL))
    feats = json.load(open(REPORT))['features']

    correct = 0; total = 0
    per_label = defaultdict(lambda: [0, 0])
    for key, pkts in flows.items():
        true_label = None
        if (key[0], key[2]) in sni_map:
            labels = sni_map[(key[0], key[2])]
            if len(labels) == 1:
                true_label = list(labels)[0]
        if true_label is None:
            continue  # không xác định được nhãn thật → bỏ qua (nhiễu nền)

        client_ip, server_ip = key[0], key[2]
        try:
            f = extract_window_features(pkts, client_ip=client_ip, server_ip=server_ip,
                                        window_id=0, flow_id=str(key), window_size=len(pkts))
        except Exception:
            continue
        for c,(lo,hi) in CLIP.items():
            if c in f: f[c] = max(lo, min(hi, f[c]))
        X = np.array([[f.get(k,0.0) for k in feats]])
        proba = booster.predict(X)[0]
        pred = KNOWN[int(np.argmax(proba))]
        conf = float(np.max(proba))

        total += 1
        per_label[true_label][1] += 1
        ok = (pred == true_label)
        if ok:
            correct += 1
            per_label[true_label][0] += 1
        print(f'  {client_ip}->{server_ip} | thật={true_label:20s} model={pred:20s} conf={conf:.2f} {"✓" if ok else "✗"}')

    print(f'\n--- KẾT QUẢ ---')
    print(f'Tổng flow đánh giá được: {total}')
    print(f'Dự đoán đúng: {correct}')
    if total:
        print(f'Accuracy: {correct/total*100:.1f}%')
    print(f'\nTheo nhãn:')
    for lb, (c, t) in per_label.items():
        if t:
            print(f'  {lb:22s}: {c}/{t} = {c/t*100:.1f}%')

if __name__ == '__main__':
    if len(sys.argv) < 2:
        print('Dùng: python ml/eval/live_eval.py <file.pcap>')
        sys.exit(1)
    evaluate(sys.argv[1])
