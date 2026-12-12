import pandas as pd, numpy as np, joblib
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import LabelEncoder
from sklearn.metrics import accuracy_score
from imblearn.over_sampling import SMOTE

df = pd.read_csv('dataset/dataset_balanced_final.csv')
FEATURES = [
    'Down_Up_Byte_Ratio','Down_Up_Packet_Ratio','Avg_Packet_Size',
    'Burstiness','Piat_Variation','Syn_Ack_Ratio',
    'ip_version','bidirectional_packets','bidirectional_duration_ms','bidirectional_bytes',
    'bidirectional_min_ps','bidirectional_mean_ps','bidirectional_stddev_ps','bidirectional_max_ps',
    'src2dst_min_ps','src2dst_mean_ps','src2dst_stddev_ps','src2dst_max_ps',
    'dst2src_min_ps','dst2src_mean_ps','dst2src_stddev_ps','dst2src_max_ps',
    'bidirectional_min_piat_ms','bidirectional_mean_piat_ms','bidirectional_stddev_piat_ms','bidirectional_max_piat_ms',
    'src2dst_min_piat_ms','src2dst_mean_piat_ms','src2dst_stddev_piat_ms','src2dst_max_piat_ms',
    'dst2src_min_piat_ms','dst2src_mean_piat_ms','dst2src_stddev_piat_ms','dst2src_max_piat_ms',
    'src2dst_duration_ms','src2dst_packets','src2dst_bytes',
    'dst2src_duration_ms','dst2src_packets','dst2src_bytes',
    'bidirectional_syn_packets','bidirectional_cwr_packets','bidirectional_ece_packets','bidirectional_urg_packets','bidirectional_ack_packets','bidirectional_psh_packets','bidirectional_rst_packets','bidirectional_fin_packets',
    'src2dst_syn_packets','src2dst_cwr_packets','src2dst_ece_packets','src2dst_urg_packets','src2dst_ack_packets','src2dst_psh_packets','src2dst_rst_packets','src2dst_fin_packets',
    'dst2src_syn_packets','dst2src_cwr_packets','dst2src_ece_packets','dst2src_urg_packets','dst2src_ack_packets','dst2src_psh_packets','dst2src_rst_packets','dst2src_fin_packets'
]
valid = [c for c in FEATURES if c in df.columns]
X = df[valid].fillna(0)
le = LabelEncoder()
y = le.fit_transform(df['Category'])

Xtr,Xte,ytr,yte = train_test_split(X,y,test_size=0.3,random_state=42,stratify=y)
sm = SMOTE(random_state=42)
Xtr,ytr = sm.fit_resample(Xtr,ytr)

# Train DUNG cau hinh file cua ban
rf = RandomForestClassifier(n_estimators=200,max_depth=20,class_weight='balanced',random_state=42,n_jobs=-1)
rf.fit(Xtr,ytr)

tr = accuracy_score(ytr, rf.predict(Xtr))
te = accuracy_score(yte, rf.predict(Xte))
print("="*50)
print(f"Train acc : {tr:.4f}")
print(f"Test  acc : {te:.4f}")
print(f"Gap       : {tr-te:.4f}")
if tr-te < 0.03:
    print("=> KHONG overfit")
elif tr-te < 0.10:
    print("=> Overfit nhe (binh thuong)")
else:
    print("=> OVERFIT THAT")

cv = cross_val_score(rf, X, y, cv=5, n_jobs=-1)
print(f"CV 5-fold : {cv.mean():.4f} +/- {cv.std():.4f}")

print("\n--- Kiem tra ip_version trong dataset ---")
print(df['ip_version'].value_counts())

print("\n--- Kiem tra so luong feature ---")
print(f"So feature dung: {X.shape[1]}")

imp = pd.DataFrame({'feature':X.columns,'imp':rf.feature_importances_}).sort_values('imp',ascending=False)
print("\nTOP 10 FEATURE:")
print(imp.head(10).to_string(index=False))
