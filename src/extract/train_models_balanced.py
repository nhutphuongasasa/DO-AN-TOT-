"""
train_models_balanced.py
Train Random Forest + XGBoost trên tập cân bằng 6 category.
Output: results/rf_xgb_balanced/
"""

import joblib
import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import LabelEncoder
from sklearn.metrics import accuracy_score, f1_score, confusion_matrix
import json
import os

# ============ CẤU HÌNH ============
TRAIN_FILE = 'dataset/train_11281flows_20261209_1652.csv'
VAL_FILE   = 'dataset/val_2418flows_20261209_1652.csv'
TEST_FILE  = 'dataset/test_2418flows_20261209_1652.csv'
OUTPUT_DIR = 'results/rf_xgb_balanced'

# Siêu tham số RF
RF_PARAMS = {
    'n_estimators': 200,
    'max_depth': 20,
    'min_samples_leaf': 2,
    'class_weight': 'balanced',
    'random_state': 42,
    'n_jobs': -1,
    'verbose': 1
}

# Siêu tham số XGB
XGB_PARAMS = {
    'n_estimators': 200,
    'max_depth': 6,
    'learning_rate': 0.1,
    'objective': 'multi:softprob',
    'random_state': 42,
    'n_jobs': -1,
    'eval_metric': 'mlogloss'
}

# ============ 1. LOAD DỮ LIỆU ============
print('=' * 60)
print('LOAD DỮ LIỆU TẬP CÂN BẰNG (6 CATEGORY)')
print('=' * 60)

train_df = pd.read_csv(TRAIN_FILE)
val_df   = pd.read_csv(VAL_FILE)
test_df  = pd.read_csv(TEST_FILE)

feature_cols = [c for c in train_df.columns if c != 'Label']
print(f'Số feature: {len(feature_cols)}')
print(f'Train: {len(train_df)} | Val: {len(val_df)} | Test: {len(test_df)}')

print('\nPhân bố nhãn tập Train:')
print(train_df['Label'].value_counts().to_string())
print()

X_train = train_df[feature_cols].values
X_val   = val_df[feature_cols].values
X_test  = test_df[feature_cols].values

le = LabelEncoder()
y_train = le.fit_transform(train_df['Label'].values)
y_val   = le.transform(val_df['Label'].values)
y_test  = le.transform(test_df['Label'].values)

print(f'Classes: {list(le.classes_)}')
print()

# ============ 2. TRAIN RANDOM FOREST ============
print('=' * 60)
print('TRAIN RANDOM FOREST')
print('=' * 60)
rf = RandomForestClassifier(**RF_PARAMS)
rf.fit(X_train, y_train)
print('Xong RF!\n')

rf_metrics = {}
for name, X, y in [('Train', X_train, y_train), ('Val', X_val, y_val), ('Test', X_test, y_test)]:
    y_pred = rf.predict(X)
    acc = accuracy_score(y, y_pred)
    mf1 = f1_score(y, y_pred, average='macro')
    wf1 = f1_score(y, y_pred, average='weighted')
    rf_metrics[name.lower()] = {
        'accuracy': float(acc),
        'macro_f1': float(mf1),
        'weighted_f1': float(wf1)
    }
    print(f'RF {name:5s}: Acc={acc:.4f} | Macro-F1={mf1:.4f} | Weighted-F1={wf1:.4f}')

cm_rf = confusion_matrix(y_test, rf.predict(X_test))
rf_metrics['test']['confusion_matrix'] = cm_rf.tolist()
rf_metrics['classes'] = list(le.classes_)
print('\nConfusion Matrix RF (Test):')
print(pd.DataFrame(cm_rf, index=le.classes_, columns=le.classes_).to_string())
print()

# ============ 3. TRAIN XGBOOST ============
print('=' * 60)
print('TRAIN XGBOOST')
print('=' * 60)
xgb = None
xgb_metrics = None
try:
    from xgboost import XGBClassifier
    xgb_params = XGB_PARAMS.copy()
    xgb_params['num_class'] = len(le.classes_)
    xgb = XGBClassifier(**xgb_params)
    xgb.fit(X_train, y_train, eval_set=[(X_val, y_val)], verbose=False)
    print('Xong XGB!\n')

    xgb_metrics = {}
    for name, X, y in [('Train', X_train, y_train), ('Val', X_val, y_val), ('Test', X_test, y_test)]:
        y_pred = xgb.predict(X)
        acc = accuracy_score(y, y_pred)
        mf1 = f1_score(y, y_pred, average='macro')
        wf1 = f1_score(y, y_pred, average='weighted')
        xgb_metrics[name.lower()] = {
            'accuracy': float(acc),
            'macro_f1': float(mf1),
            'weighted_f1': float(wf1)
        }
        print(f'XGB {name:5s}: Acc={acc:.4f} | Macro-F1={mf1:.4f} | Weighted-F1={wf1:.4f}')

    cm_xgb = confusion_matrix(y_test, xgb.predict(X_test))
    xgb_metrics['test']['confusion_matrix'] = cm_xgb.tolist()
    xgb_metrics['classes'] = list(le.classes_)
    print('\nConfusion Matrix XGB (Test):')
    print(pd.DataFrame(cm_xgb, index=le.classes_, columns=le.classes_).to_string())
    print()
except Exception as e:
    print(f'LỖI XGBoost: {e}')
    print('Bỏ qua XGBoost, chỉ dùng RF.\n')

# ============ 4. FEATURE IMPORTANCE ============
print('=' * 60)
print('TOP 15 FEATURE IMPORTANCE (RF)')
print('=' * 60)
imp = pd.DataFrame({'feature': feature_cols, 'importance': rf.feature_importances_})
imp = imp.sort_values('importance', ascending=False)
print(imp.head(15).to_string(index=False))
print()

# ============ 5. LƯU KẾT QUẢ ============
os.makedirs(OUTPUT_DIR, exist_ok=True)
joblib.dump(rf, f'{OUTPUT_DIR}/RF_balanced.pkl')
joblib.dump(le, f'{OUTPUT_DIR}/label_encoder.pkl')
if xgb is not None:
    joblib.dump(xgb, f'{OUTPUT_DIR}/XGB_balanced.pkl')

with open(f'{OUTPUT_DIR}/metrics_rf.json', 'w') as f:
    json.dump(rf_metrics, f, indent=2)
if xgb_metrics is not None:
    with open(f'{OUTPUT_DIR}/metrics_xgb.json', 'w') as f:
        json.dump(xgb_metrics, f, indent=2)

imp.to_csv(f'{OUTPUT_DIR}/feature_importance_rf.csv', index=False)

print('=' * 60)
print('ĐÃ LƯU KẾT QUẢ VÀO:', OUTPUT_DIR)
print('=' * 60)
print(f'  {OUTPUT_DIR}/RF_balanced.pkl')
print(f'  {OUTPUT_DIR}/XGB_balanced.pkl' if xgb else '  (XGB lỗi, không lưu)')
print(f'  {OUTPUT_DIR}/label_encoder.pkl')
print(f'  {OUTPUT_DIR}/metrics_rf.json')
print(f'  {OUTPUT_DIR}/metrics_xgb.json' if xgb else '  (XGB lỗi, không lưu)')
print(f'  {OUTPUT_DIR}/feature_importance_rf.csv')
print()
print('HOÀN TẤT! Chạy xong, paste output vào chat.')