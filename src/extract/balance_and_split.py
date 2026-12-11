#!/usr/bin/env python3
"""Cân bằng dữ liệu + chia tập Train/Val/Test 70/15/15."""
import pandas as pd
import numpy as np
import glob
import sys
import os
from sklearn.model_selection import train_test_split
from imblearn.over_sampling import SMOTE

# Các cột metadata cần bỏ (string, không dùng cho SMOTE/RF)
DROP_COLS = [
    "id", "expiration_id", "src_ip", "src_mac", "src_oui",
    "dst_ip", "dst_mac", "dst_oui", "vlan_id", "tunnel_id",
    "bidirectional_first_seen_ms", "bidirectional_last_seen_ms",
    "src2dst_first_seen_ms", "src2dst_last_seen_ms",
    "dst2src_first_seen_ms", "dst2src_last_seen_ms",
    "application_name", "application_category_name",
    "application_is_guessed", "application_confidence",
    "requested_server_name", "client_fingerprint", "server_fingerprint",
    "user_agent", "content_type",
]


def load_data(csv_folder="csv_flows"):
    """Đọc tất cả CSV, gộp lại, chỉ giữ cột số + Label."""
    files = glob.glob(f"{csv_folder}/*.csv")
    print(f"Tìm thấy {len(files)} file CSV")

    dfs = []
    for f in files:
        df = pd.read_csv(f)
        app = f.split("/")[-1].replace(".csv", "").rsplit("_", 1)[0]
        df["Label"] = app
        dfs.append(df)

    data = pd.concat(dfs, ignore_index=True)
    print(f"Tổng số flow: {len(data)}")
    print(f"Số lớp: {data['Label'].nunique()}")

    # Bỏ cột metadata string
    cols_to_drop = [c for c in DROP_COLS if c in data.columns]
    data = data.drop(columns=cols_to_drop)

    # Chỉ giữ cột số (bỏ Label ra để xử lý riêng)
    label_col = data["Label"]
    data = data.drop(columns=["Label"])
    numeric_cols = data.select_dtypes(include=[np.number]).columns.tolist()
    data = data[numeric_cols]
    data["Label"] = label_col

    print(f"Số cột feature (số): {len(numeric_cols)}")

    # Loại bỏ hàng có NaN hoặc inf
    data = data.replace([np.inf, -np.inf], np.nan).dropna()
    print(f"Số flow sau dropna: {len(data)}")

    return data


def balance_data(data, method="smote"):
    """Cân bằng dữ liệu bằng SMOTE hoặc undersampling."""
    feat_cols = [c for c in data.columns if c != "Label"]
    X = data[feat_cols]
    y = data["Label"]

    print("\n=== TRƯỚC KHI CÂN BẰNG ===")
    print(y.value_counts())

    if method == "smote":
        print("\nĐang áp dụng SMOTE...")
        min_samples = y.value_counts().min()
        k_neighbors = min(5, min_samples - 1)
        smote = SMOTE(random_state=42, k_neighbors=k_neighbors)
        X_res, y_res = smote.fit_resample(X, y)
    elif method == "undersample":
        print("\nĐang áp dụng undersampling...")
        min_count = y.value_counts().min()
        idx = y.groupby(y).apply(
            lambda x: x.sample(min_count, random_state=42).index
        ).explode()
        X_res = X.loc[idx].reset_index(drop=True)
        y_res = y.loc[idx].reset_index(drop=True)
    else:
        raise ValueError("method phải là 'smote' hoặc 'undersample'")

    balanced = pd.concat(
        [X_res.reset_index(drop=True), y_res.reset_index(drop=True)], axis=1
    )
    print("\n=== SAU KHI CÂN BẰNG ===")
    print(balanced["Label"].value_counts())
    print(f"Tổng flow sau cân bằng: {len(balanced)}")
    return balanced


def split_data(data, output_dir="dataset"):
    """Chia tập 70/15/15 stratified."""
    os.makedirs(output_dir, exist_ok=True)

    train, temp = train_test_split(
        data, test_size=0.30, stratify=data["Label"], random_state=42
    )
    val, test = train_test_split(
        temp, test_size=0.50, stratify=temp["Label"], random_state=42
    )

    print("\n=== KÍCH THƯỚC TẬP ===")
    print(f"Train: {len(train)} ({len(train)/len(data)*100:.1f}%)")
    print(f"Val:   {len(val)} ({len(val)/len(data)*100:.1f}%)")
    print(f"Test:  {len(test)} ({len(test)/len(data)*100:.1f}%)")

    print("\n=== PHÂN BỐ THEO LỚP ===")
    dist = pd.DataFrame({
        "Train": train["Label"].value_counts(),
        "Val": val["Label"].value_counts(),
        "Test": test["Label"].value_counts(),
    }).fillna(0).astype(int)
    dist["Tổng"] = dist.sum(axis=1)
    print(dist)

    train.to_csv(f"{output_dir}/train.csv", index=False)
    val.to_csv(f"{output_dir}/val.csv", index=False)
    test.to_csv(f"{output_dir}/test.csv", index=False)
    print(f"\n✅ Đã lưu: {output_dir}/train.csv, val.csv, test.csv")


if __name__ == "__main__":
    method = sys.argv[1] if len(sys.argv) > 1 else "smote"
    print(f"=== PHƯƠNG PHÁP: {method.upper()} ===\n")

    data = load_data("csv_flows")
    balanced = balance_data(data, method=method)
    split_data(balanced, output_dir="dataset")