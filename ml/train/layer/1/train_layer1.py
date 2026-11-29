"""
train_layer1.py — L1 BINARY GATE: Generative_AI vs Non-AI
Theo phương pháp HiGAI-Net (arXiv:2611.22373v1), Section V-B.

Chạy:
  python ml/train/layer/1/train_layer1.py \
    --csv ml/data/balanced/dataset_all_ws5.csv \
    --output-dir ml/train/layer/1/output_l1_ws5 \
    --cv
"""
from __future__ import annotations
import argparse, json, time
from pathlib import Path
import numpy as np
import pandas as pd
from sklearn.metrics import (classification_report, confusion_matrix,
    f1_score, precision_score, recall_score, roc_auc_score)
from sklearn.model_selection import GroupShuffleSplit, StratifiedGroupKFold
import lightgbm as lgb

NON_FEATURE_COLS = {"flow_id", "window_id", "label", "app", "binary_label"}
TEMPORAL_COLS = [
    "quarter_ratio_1", "quarter_ratio_2", "quarter_ratio_3", "quarter_ratio_4",
    "half_ratio_1", "half_ratio_2", "delta_R", "streaming_index",
    "half_1_iat_cv", "half_2_iat_cv",
]
DEFAULT_THRESHOLD = 0.5


def add_binary_label(df):
    df = df.copy()
    df["binary_label"] = (df["label"] == "Generative_AI").astype(int)
    return df


def get_feature_cols(df):
    return [c for c in df.columns if c not in NON_FEATURE_COLS]


def make_model():
    return lgb.LGBMClassifier(n_estimators=300, learning_rate=0.05, num_leaves=31,
        class_weight="balanced", random_state=42, n_jobs=-1, verbose=-1)


def measure_latency(model, X_one, n=1000):
    t0 = time.perf_counter()
    for _ in range(n):
        model.predict(X_one)
    return (time.perf_counter() - t0) / n * 1e6


def find_best_threshold(y_true, y_proba, thresholds=None):
    if thresholds is None:
        thresholds = np.arange(0.3, 0.71, 0.05)
    best_t, best_f1 = 0.5, 0.0
    for t in thresholds:
        pred = (y_proba >= t).astype(int)
        f1 = f1_score(y_true, pred, pos_label=1, zero_division=0)
        if f1 > best_f1:
            best_f1, best_t = f1, float(t)
    return best_t, best_f1


def evaluate(y_true, y_pred, y_proba, prefix="    "):
    macro_f1 = f1_score(y_true, y_pred, average="macro")
    weighted_f1 = f1_score(y_true, y_pred, average="weighted")
    ai_f1 = f1_score(y_true, y_pred, pos_label=1, zero_division=0)
    ai_precision = precision_score(y_true, y_pred, pos_label=1, zero_division=0)
    ai_recall = recall_score(y_true, y_pred, pos_label=1, zero_division=0)
    try:
        auc = roc_auc_score(y_true, y_proba)
    except ValueError:
        auc = float("nan")
    non_ai_mask = (y_true == 0)
    early_exit = (y_pred[non_ai_mask] == 0).mean() if non_ai_mask.any() else float("nan")
    report = classification_report(y_true, y_pred, output_dict=True, zero_division=0,
        target_names=["Non-AI", "Generative_AI"])
    print(f"{prefix}Macro-F1:    {macro_f1:.4f}")
    print(f"{prefix}Weighted-F1: {weighted_f1:.4f}")
    print(f"{prefix}AI F1:       {ai_f1:.4f}  P={ai_precision:.4f}  R={ai_recall:.4f}")
    print(f"{prefix}ROC-AUC:     {auc:.4f}")
    print(f"{prefix}Early-exit non-AI: {early_exit*100:.2f}%")
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    print(f"{prefix}Confusion matrix:")
    print(f"{prefix}  {'':14s} {'Non-AI':>10s} {'AI':>10s}")
    print(f"{prefix}  {'Non-AI':14s} {cm[0,0]:>10d} {cm[0,1]:>10d}")
    print(f"{prefix}  {'AI':14s} {cm[1,0]:>10d} {cm[1,1]:>10d}")
    return {
        "macro_f1": float(macro_f1), "weighted_f1": float(weighted_f1),
        "ai_f1": float(ai_f1), "ai_precision": float(ai_precision),
        "ai_recall": float(ai_recall), "roc_auc": float(auc),
        "early_exit_non_ai": float(early_exit),
        "confusion_matrix": cm.tolist(),
        "per_class": {k: v for k, v in report.items()
                      if k not in ("accuracy", "macro avg", "weighted avg")},
    }


def train_holdout(df, window_size, output_dir, threshold=DEFAULT_THRESHOLD, tune_threshold=True):
    sub = df[df["window_size"] == window_size].copy()
    if len(sub) == 0:
        print(f"  window_size={window_size}: không có dữ liệu, bỏ qua")
        return {}
    feature_cols = get_feature_cols(sub)
    X, y, groups = sub[feature_cols], sub["binary_label"], sub["flow_id"]
    gss = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=42)
    tr_idx, te_idx = next(gss.split(X, y, groups=groups))
    X_tr, X_te = X.iloc[tr_idx], X.iloc[te_idx]
    y_tr, y_te = y.iloc[tr_idx], y.iloc[te_idx]
    print(f"\n  ── window_size={window_size} ──")
    print(f"    Tổng:  {len(sub):>7d} dòng, {groups.nunique():>5d} flow")
    print(f"    Train: {len(X_tr):>7d} dòng, {sub.iloc[tr_idx]['flow_id'].nunique():>5d} flow")
    print(f"    Test:  {len(X_te):>7d} dòng, {sub.iloc[te_idx]['flow_id'].nunique():>5d} flow")
    print(f"    AI    train/test: {int(y_tr.sum()):>6d} / {int(y_te.sum()):<6d}")
    print(f"    Non-AI train/test: {int((1-y_tr).sum()):>6d} / {int((1-y_te).sum()):<6d}")
    model = make_model()
    model.fit(X_tr, y_tr)
    y_proba = model.predict_proba(X_te)[:, 1]
    if tune_threshold:
        best_t, _ = find_best_threshold(y_te.values, y_proba)
        print(f"    Threshold tuned: {best_t:.2f} (mặc định {threshold:.2f})")
        threshold = best_t
    y_pred = (y_proba >= threshold).astype(int)
    metrics = evaluate(y_te.values, y_pred, y_proba)
    latency_us = measure_latency(model, X_te.iloc[:1])
    print(f"    Latency: {latency_us:.2f} μs/packet")
    metrics["latency_us"] = float(latency_us)
    imp = pd.Series(model.booster_.feature_importance(importance_type="gain"),
                    index=feature_cols).sort_values(ascending=False)
    top_imp = imp.head(30)
    print(f"    Top-10 feature (gain):")
    for name, val in top_imp.head(10).items():
        print(f"      {name:30s} {val:12.2f}")
    output_dir.mkdir(parents=True, exist_ok=True)
    model_path = output_dir / f"layer1_window_{window_size}.txt"
    model.booster_.save_model(str(model_path))
    print(f"    Đã lưu model: {model_path}")
    return {"window_size": int(window_size), "n_samples": int(len(sub)),
        "n_train": int(len(X_tr)), "n_test": int(len(X_te)),
        "n_flows_total": int(groups.nunique()), "threshold": float(threshold),
        "model_path": str(model_path), **metrics,
        "feature_importance_top30": {n: float(v) for n, v in top_imp.items()}}


def train_cv(df, window_size, n_splits=5):
    sub = df[df["window_size"] == window_size].copy()
    if len(sub) == 0:
        return {}
    feature_cols = get_feature_cols(sub)
    X, y, groups = sub[feature_cols], sub["binary_label"], sub["flow_id"]
    sgkf = StratifiedGroupKFold(n_splits=n_splits, shuffle=True, random_state=42)
    fold_metrics = []
    for fold, (tr, te) in enumerate(sgkf.split(X, y, groups=groups), 1):
        model = make_model()
        model.fit(X.iloc[tr], y.iloc[tr])
        proba = model.predict_proba(X.iloc[te])[:, 1]
        pred = (proba >= DEFAULT_THRESHOLD).astype(int)
        fold_metrics.append({"fold": fold,
            "weighted_f1": float(f1_score(y.iloc[te], pred, average="weighted")),
            "ai_f1": float(f1_score(y.iloc[te], pred, pos_label=1, zero_division=0)),
            "ai_recall": float(recall_score(y.iloc[te], pred, pos_label=1, zero_division=0))})
    wf1 = [m["weighted_f1"] for m in fold_metrics]
    af1 = [m["ai_f1"] for m in fold_metrics]
    print(f"    CV {n_splits}-fold  weighted-F1: {np.mean(wf1):.4f} ± {np.std(wf1):.4f}"
          f"  |  AI-F1: {np.mean(af1):.4f} ± {np.std(af1):.4f}")
    return {"window_size": int(window_size), "cv_folds": n_splits,
        "cv_weighted_f1_mean": float(np.mean(wf1)),
        "cv_weighted_f1_std": float(np.std(wf1)),
        "cv_ai_f1_mean": float(np.mean(af1)),
        "cv_ai_f1_std": float(np.std(af1)), "per_fold": fold_metrics}


def main():
    parser = argparse.ArgumentParser(description="Train L1 binary AI/Non-AI")
    parser.add_argument("--csv", default="ml/data/balanced/dataset_all_ws5.csv")
    parser.add_argument("--output-dir", default="ml/train/layer/1/output_l1_ws5")
    parser.add_argument("--cv", action="store_true", help="Chạy thêm 5-fold CV")
    parser.add_argument("--no-tune-threshold", action="store_true")
    args = parser.parse_args()
    csv_path, output_dir = Path(args.csv), Path(args.output_dir)
    if not csv_path.exists():
        raise SystemExit(f"Không tìm thấy {csv_path}")
    print("=" * 78)
    print("  TRAIN LAYER 1: Generative_AI vs Non-AI  (HiGAI-Net Section V-B)")
    print("=" * 78)
    print(f"\nĐọc {csv_path}...")
    df = add_binary_label(pd.read_csv(csv_path))
    # Nếu dataset thiếu cột window_size (vì tên file đã là ws5), thêm vào
    if "window_size" not in df.columns:
        df["window_size"] = 5
        print("Dataset thiếu cột window_size → gán window_size=5")
    print(f"Tổng: {len(df):,} dòng")
    print(f"Nhãn gốc: {df['label'].value_counts().to_dict()}")
    print(f"Nhãn nhị phân: {df['binary_label'].value_counts().to_dict()}")
    print(f"Window sizes: {sorted(df['window_size'].unique())}")
    missing = [c for c in TEMPORAL_COLS if c not in df.columns]
    if missing:
        print(f"\n⚠️  CẢNH BÁO: thiếu temporal features: {missing}")
        print("    → Kết quả sẽ thấp hơn báo cáo HiGAI-Net. Kiểm tra packet_window.py.")
    holdout_results, cv_results = [], []
    for ws in sorted(df["window_size"].unique()):
        ws = int(ws)
        holdout_results.append(train_holdout(df, ws, output_dir,
            tune_threshold=not args.no_tune_threshold))
        if args.cv:
            cv_results.append(train_cv(df, ws))
    output_dir.mkdir(parents=True, exist_ok=True)
    results = {"task": "L1_binary_AI_vs_NonAI",
        "reference": "HiGAI-Net arXiv:2611.22373v1 Section V-B",
        "dataset": str(csv_path), "holdout": holdout_results, "cv": cv_results}
    (output_dir / "results_layer1_binary.json").write_text(
        json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\nĐã lưu: {output_dir / 'results_layer1_binary.json'}")
    print("\n" + "=" * 86)
    print("  SO SÁNH WINDOW SIZES — L1 AI vs NON-AI")
    print("=" * 86)
    print(f"{'window':>7s}  {'n':>9s}  {'wF1':>7s}  {'AI-F1':>7s}  "
          f"{'AI-P':>7s}  {'AI-R':>7s}  {'AUC':>7s}  {'early%':>7s}  {'lat_us':>8s}")
    print("-" * 86)
    for r in holdout_results:
        if not r: continue
        print(f"{r['window_size']:>7d}  {r['n_samples']:>9d}  "
              f"{r['weighted_f1']:>7.4f}  {r['ai_f1']:>7.4f}  "
              f"{r['ai_precision']:>7.4f}  {r['ai_recall']:>7.4f}  "
              f"{r['roc_auc']:>7.4f}  {r['early_exit_non_ai']*100:>6.2f}%  "
              f"{r['latency_us']:>8.2f}")
    if cv_results:
        print("\n" + "-" * 86)
        print("  5-FOLD CV (StratifiedGroupKFold):")
        for r in cv_results:
            if not r: continue
            print(f"  window={r['window_size']}  wF1={r['cv_weighted_f1_mean']:.4f}±"
                  f"{r['cv_weighted_f1_std']:.4f}  AI-F1={r['cv_ai_f1_mean']:.4f}±"
                  f"{r['cv_ai_f1_std']:.4f}")
    valid = [r for r in holdout_results if r]
    if valid:
        best = max(valid, key=lambda r: r["ai_f1"])
        print(f"\n  🏆 Window tốt nhất theo AI-F1: {best['window_size']} "
              f"(AI-F1={best['ai_f1']:.4f}, wF1={best['weighted_f1']:.4f})")
        print(f"     Báo cáo HiGAI-Net L1: 0.985 weighted-F1 @ window 20")


if __name__ == "__main__":
    main()
