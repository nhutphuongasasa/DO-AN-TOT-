# src/pipeline/main.py
import os
import json
import argparse
import tempfile
from .feature_extractor import parse_pcap, to_feature
from .flow_processor import extract_flows, split_flow_to_file, get_sni_from_flow, get_label_from_sni
from .inference import InferenceEngine

def main():
    parser = argparse.ArgumentParser(description="Production Pipeline: Pcap -> Flow -> Feature -> ML -> JSON")
    parser.add_argument("--input", required=True, help="Đường dẫn file pcap đầu vào")
    parser.add_argument("--output", default="results.json", help="Đường dẫn file JSON đầu ra")
    args = parser.parse_args()

    if not os.path.exists(args.input):
        print(f"❌ Không tìm thấy file: {args.input}")
        return

    print(f"🚀 Đang xử lý: {args.input}")
    engine = InferenceEngine()
    
    flows = extract_flows(args.input)
    print(f"   Tìm thấy {len(flows)} flow.")

    results = []
    for idx, (proto, sid) in enumerate(flows):
        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as tmp:
            tmp_file = tmp.name
            
        split_flow_to_file(args.input, proto, sid, tmp_file)
        sni = get_sni_from_flow(tmp_file)
        true_label = get_label_from_sni(sni)

        ts, sizes = parse_pcap(tmp_file)
        if ts is not None:
            feat = to_feature(ts, sizes)
            if feat is not None:
                pred_label, ll_score, confidence = engine.predict(feat)
                results.append({
                    "flow_id": f"{proto}_{sid}",
                    "true_label": true_label,
                    "pred_label": pred_label,
                    "log_likelihood": ll_score,
                    "confidence": confidence
                })

        os.remove(tmp_file)
        if (idx+1) % 50 == 0:
            print(f"   Đã xử lý {idx+1}/{len(flows)} flow...")

    with open(args.output, "w") as f:
        json.dump(results, f, indent=2)

    print(f"✅ Đã ghi kết quả vào: {args.output}")
    if results:
        total = len(results)
        correct = sum(1 for r in results if r["true_label"] == r["pred_label"])
        print(f"\n--- TỔNG KẾT ---")
        print(f"Tổng flow: {total}")
        print(f"Đúng: {correct} ({correct/total*100:.1f}%)")
        print(f"Sai: {total-correct} ({(total-correct)/total*100:.1f}%)")

if __name__ == "__main__":
    main()