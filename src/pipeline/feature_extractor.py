"""Module 3: Trích xuất 59 feature từ flow."""
import pandas as pd
import joblib

def load_feature_names(model_path="models/RF_retrained.pkl"):
    rf = joblib.load(model_path)
    return list(rf.feature_names_in_)

def extract_features(flow, required_features):
    """Trích xuất 59 feature từ một flow."""
    try:
        features = {col: getattr(flow, col) for col in required_features}
        return pd.DataFrame([features])
    except AttributeError:
        return None

if __name__ == "__main__":
    from flow_generator import generate_flows
    required = load_feature_names()
    for i, flow in enumerate(generate_flows("facebook_15min.pcap")):
        if i < 3:
            X = extract_features(flow, required)
            if X is not None:
                print(f"Flow {i}: {X.shape[1]} features")
