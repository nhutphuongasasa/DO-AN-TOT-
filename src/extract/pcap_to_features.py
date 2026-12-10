#!/usr/bin/env python3
"""pcap -> CSV feature (khớp header RF/XGBoost train)."""
import sys, pandas as pd
from nfstream import NFStreamer

def pcap_to_df(pcap, label):
    rows = []
    for f in NFStreamer(source=str(pcap), statistical_analysis=True):
        rows.append({
            "protocol": f.protocol,
            "ip_version": f.ip_version,
            "bidirectional_duration_ms": f.bidirectional_duration_ms,
            "bidirectional_packets": f.bidirectional_packets,
            "bidirectional_bytes": f.bidirectional_bytes,
            "src2dst_duration_ms": f.src2dst_duration_ms,
            "src2dst_packets": f.src2dst_packets,
            "src2dst_bytes": f.src2dst_bytes,
            "dst2src_duration_ms": f.dst2src_duration_ms,
            "dst2src_packets": f.dst2src_packets,
            "dst2src_bytes": f.dst2src_bytes,
            "bidirectional_min_ps": f.bidirectional_min_ps,
            "bidirectional_mean_ps": f.bidirectional_mean_ps,
            "bidirectional_stddev_ps": f.bidirectional_stddev_ps,
            "bidirectional_max_ps": f.bidirectional_max_ps,
            "src2dst_min_ps": f.src2dst_min_ps,
            "src2dst_mean_ps": f.src2dst_mean_ps,
            "src2dst_stddev_ps": f.src2dst_stddev_ps,
            "src2dst_max_ps": f.src2dst_max_ps,
            "dst2src_min_ps": f.dst2src_min_ps,
            "dst2src_mean_ps": f.dst2src_mean_ps,
            "dst2src_stddev_ps": f.dst2src_stddev_ps,
            "dst2src_max_ps": f.dst2src_max_ps,
            "bidirectional_min_piat_ms": f.bidirectional_min_piat_ms,
            "bidirectional_mean_piat_ms": f.bidirectional_mean_piat_ms,
            "bidirectional_stddev_piat_ms": f.bidirectional_stddev_piat_ms,
            "bidirectional_max_piat_ms": f.bidirectional_max_piat_ms,
            "src2dst_min_piat_ms": f.src2dst_min_piat_ms,
            "src2dst_mean_piat_ms": f.src2dst_mean_piat_ms,
            "src2dst_stddev_piat_ms": f.src2dst_stddev_piat_ms,
            "src2dst_max_piat_ms": f.src2dst_max_piat_ms,
            "dst2src_min_piat_ms": f.dst2src_min_piat_ms,
            "dst2src_mean_piat_ms": f.dst2src_mean_piat_ms,
            "dst2src_stddev_piat_ms": f.dst2src_stddev_piat_ms,
            "dst2src_max_piat_ms": f.dst2src_max_piat_ms,
            "bidirectional_syn_packets": f.bidirectional_syn_packets,
            "bidirectional_cwr_packets": f.bidirectional_cwr_packets,
            "bidirectional_ece_packets": f.bidirectional_ece_packets,
            "bidirectional_urg_packets": f.bidirectional_urg_packets,
            "bidirectional_ack_packets": f.bidirectional_ack_packets,
            "bidirectional_psh_packets": f.bidirectional_psh_packets,
            "bidirectional_rst_packets": f.bidirectional_rst_packets,
            "bidirectional_fin_packets": f.bidirectional_fin_packets,
            "src2dst_syn_packets": f.src2dst_syn_packets,
            "src2dst_cwr_packets": f.src2dst_cwr_packets,
            "src2dst_ece_packets": f.src2dst_ece_packets,
            "src2dst_urg_packets": f.src2dst_urg_packets,
            "src2dst_ack_packets": f.src2dst_ack_packets,
            "src2dst_psh_packets": f.src2dst_psh_packets,
            "src2dst_rst_packets": f.src2dst_rst_packets,
            "src2dst_fin_packets": f.src2dst_fin_packets,
            "dst2src_syn_packets": f.dst2src_syn_packets,
            "dst2src_cwr_packets": f.dst2src_cwr_packets,
            "dst2src_ece_packets": f.dst2src_ece_packets,
            "dst2src_urg_packets": f.dst2src_urg_packets,
            "dst2src_ack_packets": f.dst2src_ack_packets,
            "dst2src_psh_packets": f.dst2src_psh_packets,
            "dst2src_rst_packets": f.dst2src_rst_packets,
            "dst2src_fin_packets": f.dst2src_fin_packets,
            "Label": label,
        })
    return pd.DataFrame(rows)

if __name__ == "__main__":
    if len(sys.argv) < 4:
        print("Dùng: python3 pcap_to_features.py <input.pcap> <output.csv> <label>")
        sys.exit(1)
    pcap, out, label = sys.argv[1], sys.argv[2], sys.argv[3]
    df = pcap_to_df(pcap, label)
    df.to_csv(out, index=False)
    print(f"Đã ghi {len(df)} flow -> {out}")
    print("Cột:", list(df.columns)[:5], "...", len(df.columns), "cột")
