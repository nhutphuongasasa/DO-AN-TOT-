import os
import pandas as pd
import numpy as np
import joblib
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import LabelEncoder
from sklearn.metrics import classification_report, accuracy_score, confusion_matrix
from imblearn.over_sampling import SMOTE

# ==========================================
# 1. CẤU HÌNH ĐƯỜNG DẪN
# ==========================================
INPUT_FILE = "dataset/dataset_balanced_final.csv"
MODEL_PATH = "results/rf_category_final.pkl"
LE_PATH = "results/le_category_final.pkl"

FEATURES = [
    'Down_Up_Byte_Ratio', 'Down_Up_Packet_Ratio', 'Avg_Packet_Size', 
    'Burstiness', 'Piat_Variation', 'Syn_Ack_Ratio',
    'ip_version', 'bidirectional_packets', 'bidirectional_duration_ms', 'bidirectional_bytes',
    'bidirectional_min_ps', 'bidirectional_mean_ps', 'bidirectional_stddev_ps', 'bidirectional_max_ps',
    'src2dst_min_ps', 'src2dst_mean_ps', 'src2dst_stddev_ps', 'src2dst_max_ps',
    'dst2src_min_ps', 'dst2src_mean_ps', 'dst2src_stddev_ps', 'dst2src_max_ps',
    'bidirectional_min_piat_ms', 'bidirectional_mean_piat_ms', 'bidirectional_stddev_piat_ms', 'bidirectional_max_piat_ms',
    'src2dst_min_piat_ms', 'src2dst_mean_piat_ms', 'src2dst_stddev_piat_ms', 'src2dst_max_piat_ms',
    'dst2src_min_piat_ms', 'dst2src_mean_piat_ms', 'dst2src_stddev_piat_ms', 'dst2src_max_piat_ms',
    'src2dst_duration_ms', 'src2dst_packets', 'src2dst_bytes',
    'dst2src_duration_ms', 'dst2src_packets', 'dst2src_bytes',
    'bidirectional_syn_packets', 'bidirectional_cwr_packets', 'bidirectional_ece_packets', 'bidirectional_urg_packets', 'bidirectional_ack_packets', 'bidirectional_psh_packets', 'bidirectional_rst_packets', 'bidirectional_fin_packets',
    'src2dst_syn_packets', 'src2dst_cwr_packets', 'src2dst_ece_packets', 'src2dst_urg_packets', 'src2dst_ack_packets', 'src2dst_psh_packets', 'src2dst_rst_packets', 'src2dst_fin_packets',
    'dst2src_syn_packets', 'dst2src_cwr_packets', 'dst2src_ece_packets', 'dst2src_urg_packets', 'dst2src_ack_packets', 'dst2src_psh_packets', 'dst2src_rst_packets', 'dst2src_fin_packets'
]

# ==========================================
# 2. ĐỌC DỮ LIỆU
# ==========================================
print(f"📖 Đang đọc file: {INPUT_FILE}")
df = pd.read_csv(INPUT_FILE)
valid_features = [c for c in FEATURES if c in df.columns]
df_final = df[valid_features + ['Category']].copy().fillna(0)

# ==========================================
# 3. CHIA TẬP TRAIN / VAL / TEST
# ==========================================
print("\n✂️ Đang chia tập Train (70%) / Val (15%) / Test (15%)...")
X = df_final[valid_features]
y = df_final['Category']

le = LabelEncoder()
y_encoded = le.fit_transform(y)

X_train, X_temp, y_train, y_temp = train_test_split(X, y_encoded, test_size=0.3, random_state=42, stratify=y_encoded)
X_val, X_test, y_val, y_test = train_test_split(X_temp, y_temp, test_size=0.5, random_state=42, stratify=y_temp)

# ==========================================
# LƯU 3 TẬP RA FILE CSV MỚI
# ==========================================
print("💾 Đang lưu 3 tập dữ liệu ra file...")
os.makedirs("dataset/splits", exist_ok=True)

# Lưu Train
df_train = pd.DataFrame(X_train, columns=valid_features)
df_train['Category'] = le.inverse_transform(y_train)
df_train.to_csv("dataset/splits/train_set.csv", index=False)

# Lưu Val
df_val = pd.DataFrame(X_val, columns=valid_features)
df_val['Category'] = le.inverse_transform(y_val)
df_val.to_csv("dataset/splits/val_set.csv", index=False)

# Lưu Test
df_test = pd.DataFrame(X_test, columns=valid_features)
df_test['Category'] = le.inverse_transform(y_test)
df_test.to_csv("dataset/splits/test_set.csv", index=False)
print(f"✅ Đã lưu: dataset/splits/train_set.csv ({len(df_train)} dòng)")
print(f"✅ Đã lưu: dataset/splits/val_set.csv ({len(df_val)} dòng)")
print(f"✅ Đã lưu: dataset/splits/test_set.csv ({len(df_test)} dòng)")

# ==========================================
# 4. CÂN BẰNG DỮ LIỆU (SMOTE)
# ==========================================
print("⚖️ Đang cân bằng dữ liệu Train bằng SMOTE...")
smote = SMOTE(random_state=42)
X_train_bal, y_train_bal = smote.fit_resample(X_train, y_train)

# ==========================================
# 5. HUẤN LUYỆN RANDOM FOREST
# ==========================================
print("🤖 Đang huấn luyện Random Forest...")
rf = RandomForestClassifier(n_estimators=200, max_depth=20, class_weight="balanced", random_state=42, n_jobs=-1)
rf.fit(X_train_bal, y_train_bal)

# ==========================================
# 6. ĐÁNH GIÁ VÀ VẼ BIỂU ĐỒ
# ==========================================
print("\n📊 Đang đánh giá trên tập Validation...")
y_val_pred = rf.predict(X_val)
print(f"🎯 Val Accuracy: {accuracy_score(y_val, y_val_pred) * 100:.2f}%")

print("\n📊 Đang đánh giá trên tập Test...")
y_test_pred = rf.predict(X_test)
acc = accuracy_score(y_test, y_test_pred)
print(f"🎯 Test Accuracy: {acc * 100:.2f}%")
print("\nChi tiết trên tập Test:")
print(classification_report(y_test, y_test_pred, target_names=le.classes_))

# Vẽ Confusion Matrix
plt.figure(figsize=(10, 8))
cm = confusion_matrix(y_test, y_test_pred)
sns.heatmap(cm, annot=True, fmt='d', cmap='Blues', xticklabels=le.classes_, yticklabels=le.classes_)
plt.title('Confusion Matrix - 6 Categories (Test Set)')
plt.ylabel('Thực tế')
plt.xlabel('Dự đoán')
plt.xticks(rotation=45)
plt.tight_layout()
os.makedirs("results", exist_ok=True)
plt.savefig("results/confusion_matrix_6cat.png")
print("✅ Đã lưu ảnh: results/confusion_matrix_6cat.png")

# Lưu mô hình
joblib.dump(rf, MODEL_PATH)
joblib.dump(le, LE_PATH)
print("\n✅ Đã lưu mô hình và bộ Label Encoder thành công!")
