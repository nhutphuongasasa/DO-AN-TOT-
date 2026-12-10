#!/usr/bin/env python3
"""Pipeline tinh gọn: PCAP → Flow → Feature → AI → Dashboard."""
import sys
import os
import time
from importlib import import_module

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

flow_generator = import_module("flow_generator")
feature_extractor = import_module("feature_extractor")
ai_model = import_module("ai_model")
dashboard_module = import_module("dashboard")

def main():
    if len(sys.argv) < 2:
        print("Cách dùng: python src/pipeline/run_pipeline.py <file.pcap> [delay]")
        sys.exit(1)
    
    pcap_file = sys.argv[1]
    delay = float(sys.argv[2]) if len(sys.argv) > 2 else 0.05
    
    print("="*60)
    print("🚀 FULL PIPELINE: PCAP → FLOW → FEATURE → AI → DASHBOARD")
    print("="*60)
    print(f"📁 Input: {pcap_file}")
    print(f"⏱️  Delay: {delay}s/flow")
    print("="*60)
    
    required_features = feature_extractor.load_feature_names()
    clf = ai_model.AIClassifier()
    dashboard = dashboard_module.Dashboard()
    
    print("\n▶ BẮT ĐẦU PIPELINE...\n")
    
    try:
        for flow in flow_generator.generate_flows(pcap_file):
            if flow.bidirectional_packets < 3:
                continue
            
            X = feature_extractor.extract_features(flow, required_features)
            if X is None:
                continue
            
            label, confidence = clf.predict(X)
            dashboard.update(flow, label, confidence)
            time.sleep(delay)
    
    except KeyboardInterrupt:
        print("\n🛑 Dừng pipeline bởi người dùng.")
    
    dashboard.summary()

if __name__ == "__main__":
    main()
