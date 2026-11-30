"""
main.py — Real-time: in đầy đủ IP, flow, label, confidence + tổng kết.
"""
from __future__ import annotations
import argparse
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from capture import iter_live, iter_replay
from flow_tracker import FlowTracker
from predictor import Predictor

CONF_THRESHOLD = 0.70


def run(source, threshold=CONF_THRESHOLD):
    tracker = FlowTracker()
    predictor = Predictor()
    print(f"Threshold: {threshold:.0%} | Ctrl+C để dừng")
    print(f"{'#':>5}  {'Flow':<45} {'Label':<22} {'Conf':>6}")
    print("-"*85)

    counts = Counter()
    n = 0
    t0 = time.time()

    try:
        for rec in source:
            result = tracker.add(rec)
            if result is None:
                continue
            key, window, client, server = result
            label, conf = predictor.predict(window, client, server)
            if label is None:
                continue

            final = label if conf >= threshold else 'Unknown'
            n += 1
            counts[final] += 1
            flow_str = f"{key[0]}:{key[2]}->{key[1]}:{key[3]}"
            print(f"{n:>5}  {flow_str:<45} {final:<22} {conf:>6.1%}")
    except KeyboardInterrupt:
        pass

    dt = time.time() - t0
    print()
    print("="*85)
    print(f"Tổng: {n:,} window | {dt:.1f}s | {n/dt:,.0f} predict/s")
    print("Phân bố:")
    for k, v in counts.most_common():
        print(f"  {k:<22s} {v:>7,} ({v/n*100:>5.1f}%)" if n else "")


def main():
    parser = argparse.ArgumentParser()
    g = parser.add_mutually_exclusive_group(required=True)
    g.add_argument('--pcap')
    g.add_argument('--live', action='store_true')
    parser.add_argument('--iface', default='wlan0')
    parser.add_argument('--threshold', type=float, default=CONF_THRESHOLD)
    args = parser.parse_args()

    if args.pcap:
        run(iter_replay(args.pcap), args.threshold)
    else:
        run(iter_live(args.iface), args.threshold)


if __name__ == '__main__':
    main()
