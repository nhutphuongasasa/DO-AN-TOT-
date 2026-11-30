#!/usr/bin/env python3
"""
train_multiclass.py — Multi-class 5 nhãn (Generative_AI, Social_Network,
Video_Conference, Video_Streaming, Video_Short_Social).

Đặc điểm:
- Đọc train/holdout từ ml/data/balanced/ALL5_ws{W}_{train,holdout}.csv
- Tự động bỏ feature hằng số (nunique <= 1 trên train)
- Clip các ratio bị chia epsilon (dl_ul_byte_ratio, quarter_ratio_*, ...)
- Train LightGBM multi-class, đánh giá trên holdout sạch (không leak flow)
- Lưu model + report JSON vào ml/train/layer/2/output_multiclass_ws{W}/

Chạy:
  python ml/train/layer/2/train_multiclass.py
  python ml/train/layer/2/train_multiclass.py --windows 20
"""
from __future__ import annotations

import argparse
import json
import os
import time
from pathlib import Path

import lightgbm as lgb
import numpy as np
import pandas as pd
from sklearn.metrics import classification_report, confusion_matrix, f1_score

KNOWN = ['Generative_AI', 'Social_Network', 'Video_Conference',
         'Video_Streaming', 'Video_Short_Social']

META = {'flow_id', 'window_id', 'window_size', 'packet_count',
        'burst_gap_threshold_seconds', 'label', 'app', 'binary_label'}

# Clip các ratio bị chia epsilon (giá trị 1e13 do chia 1e-9)
CLIP_RULES = {
    'dl_ul_byte_ratio': (0, 1e6),
    'dl_ul_packet_ratio': (0, 1e6),
    'quarter_ratio_1': (0, 1e6),
    'quarter_ratio_2': (0, 1e6),
    'quarter_ratio_3': (0, 1e6),
    'quarter_ratio_4': (0, 1e6),
    'half_ratio_1': (0, 1e6),
    'half_ratio_2': (0, 1e6),
    'delta_R': (-1e6, 1e6),
    'streaming_index': (0, 1),
}


def prep_features(tr: pd.DataFrame, ho: pd.DataFrame):
    feats = [c for c in tr.columns if c not in META]
    const = [c for c in feats if tr[c].nunique(dropna=True) <= 1]
    feats = [c for c in feats if c not in const]
    for c, (lo, hi) in CLIP_RULES.items():
        if c in feats:
            tr[c] = tr[c].clip(lo, hi)
            ho[c] = ho[c].clip(lo, hi)
    return feats, const


def make_model():
    return lgb.LGBMClassifier(
        n_estimators=500, learning_rate=0.05, num_leaves=31,
        class_weight='balanced', random_state=42, n_jobs=-1, verbose=-1)


def train_one(window: str, data_dir: Path, out_root: Path) -> dict:
    print('\n' + '=' * 72)
    print(f'🚀 MULTI-CLASS 5 NHÃN — ws{window}')
    print('=' * 72)

    tr_path = data_dir / f'ALL5_ws{window}_train.csv'
    ho_path = data_dir / f'ALL5_ws{window}_holdout.csv'
    if not tr_path.exists() or not ho_path.exists():
        print(f'  ⚠️ Thiếu file: {tr_path} / {ho_path}')
        return {}

    tr = pd.read_csv(tr_path)
    ho = pd.read_csv(ho_path)

    feats, const = prep_features(tr, ho)
    print(f'  Feature: 36 gốc | bỏ hằng số {len(const)} | còn {len(feats)}')
    if const:
        print(f'  Bỏ: {const}')

    X_tr, y_tr = tr[feats], tr['label']
    X_ho, y_ho = ho[feats], ho['label']
    print(f'  Train: {len(X_tr):,} | Holdout: {len(X_ho):,}')
    print(f'  Train nhãn: {dict(y_tr.value_counts())}')
    print(f'  Holdout nhãn: {dict(y_ho.value_counts())}')

    t0 = time.perf_counter()
    model = make_model()
    model.fit(X_tr, y_tr)
    train_time = time.perf_counter() - t0

    # Latency (μs/mẫu)
    t0 = time.perf_counter()
    for _ in range(100):
        model.predict(X_ho.iloc[:1])
    latency = (time.perf_counter() - t0) / 100 * 1e6

    y_pred = model.predict(X_ho)
    wf1 = f1_score(y_ho, y_pred, average='weighted')
    mf1 = f1_score(y_ho, y_pred, average='macro')
    rep = classification_report(y_ho, y_pred, output_dict=True, digits=4)
    cm = confusion_matrix(y_ho, y_pred, labels=KNOWN)

    print(f'\n  ==> W-F1: {wf1:.4f} | Macro-F1: {mf1:.4f}')
    print(f'  Train time: {train_time:.2f}s | Latency: {latency:.2f} μs')
    print('  F1 từng nhãn:')
    for lb in KNOWN:
        if lb in rep:
            f1 = rep[lb]['f1-score']
            flag = '✅' if f1 >= 0.80 else '⚠️' if f1 >= 0.60 else '❌'
            print(f'     {flag} {lb:22s} F1={f1:.4f} '
                  f'(P={rep[lb]["precision"]:.3f} R={rep[lb]["recall"]:.3f})')

    print('  Confusion Matrix (hàng=thật, cột=dự đoán):')
    print('  labels:', KNOWN)
    print(cm)

    imp = pd.Series(model.booster_.feature_importance(importance_type='gain'),
                    index=feats).sort_values(ascending=False)
    print('  Top-10 feature (gain):')
    for name, val in imp.head(10).items():
        print(f'    {name:30s} {val:12.2f}')

    out_dir = out_root / f'output_multiclass_ws{window}'
    out_dir.mkdir(parents=True, exist_ok=True)
    model.booster_.save_model(str(out_dir / 'model_multiclass.txt'))
    report = {
        'window': f'ws{window}',
        'weighted_f1': float(wf1),
        'macro_f1': float(mf1),
        'classification_report': rep,
        'confusion_matrix': cm.tolist(),
        'labels': KNOWN,
        'n_train': int(len(X_tr)),
        'n_holdout': int(len(X_ho)),
        'n_features': len(feats),
        'features': feats,
        'const_removed': const,
        'clip_rules': {k: list(v) for k, v in CLIP_RULES.items()},
        'train_time_s': float(train_time),
        'latency_us': float(latency),
        'feature_importance_top30': {n: float(v) for n, v in imp.head(30).items()},
    }
    with open(out_dir / 'report.json', 'w', encoding='utf-8') as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    print(f'  ✅ Lưu model + report: {out_dir}/')

    return {
        'window': f'ws{window}',
        'wf1': float(wf1),
        'mf1': float(mf1),
        'per_label': {lb: rep[lb]['f1-score'] for lb in KNOWN if lb in rep},
        'train_time_s': float(train_time),
        'latency_us': float(latency),
        'n_features': len(feats),
    }


def main():
    parser = argparse.ArgumentParser(description='Train multi-class 5 nhãn')
    parser.add_argument('--data-dir', default='ml/data/balanced')
    parser.add_argument('--out-dir', default='ml/train/layer/2')
    parser.add_argument('--windows', default='5,10,20',
                        help='Danh sách cửa sổ, cách nhau dấu phẩy')
    args = parser.parse_args()

    data_dir = Path(args.data_dir)
    out_root = Path(args.out_dir)
    out_root.mkdir(parents=True, exist_ok=True)

    windows = [w.strip() for w in args.windows.split(',') if w.strip()]
    results = []
    for w in windows:
        r = train_one(w, data_dir, out_root)
        if r:
            results.append(r)

    if not results:
        print('❌ Không có kết quả nào.')
        return

    print('\n' + '=' * 72)
    print('📊 TỔNG HỢP MULTI-CLASS 5 NHÃN')
    print('=' * 72)
    rows = []
    for r in results:
        row = {'window': r['window'], 'W-F1': round(r['wf1'], 4),
               'Macro-F1': round(r['mf1'], 4),
               'train_s': round(r['train_time_s'], 2),
               'lat_us': round(r['latency_us'], 2)}
        for lb in KNOWN:
            row[lb] = round(r['per_label'].get(lb, 0), 4)
        rows.append(row)
    comp = pd.DataFrame(rows)
    print(comp.to_string(index=False))
    comp_path = out_root / 'compare_multiclass.csv'
    comp.to_csv(comp_path, index=False)
    print(f'\n✅ Lưu bảng tổng hợp: {comp_path}')


if __name__ == '__main__':
    main()
