"""Module 4: Random Forest dự đoán."""
import joblib
import numpy as np

class AIClassifier:
    def __init__(self, model_path="results/rf_balanced_13app.pkl", le_path="results/le_balanced_13app.pkl"):
        print("🤖 Load AI Model...")
        self.rf = joblib.load(model_path)
        self.le = joblib.load(le_path)
        print("✅ Model loaded!")
    
    def predict(self, X):
        """Dự đoán nhãn và độ tự tin."""
        pred_idx = self.rf.predict(X)[0]
        pred_label = self.le.inverse_transform([pred_idx])[0]
        proba = self.rf.predict_proba(X)[0]
        confidence = max(proba) * 100
        return pred_label, confidence

if __name__ == "__main__":
    from flow_generator import generate_flows
    from feature_extractor import load_feature_names, extract_features
    
    clf = AIClassifier()
    required = load_feature_names()
    
    for i, flow in enumerate(generate_flows("facebook_15min.pcap")):
        X = extract_features(flow, required)
        if X is not None:
            label, conf = clf.predict(X)
            print(f"Flow {i}: {label} ({conf:.1f}%)")
