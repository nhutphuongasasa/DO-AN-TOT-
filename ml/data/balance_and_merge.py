"""
balance_and_merge.py
Gộp các file CSV riêng lẻ, undersampling Video/Social nếu cần, và lưu file cuối cùng.
"""

import pandas as pd
import glob

# Đọc tất cả file trong thư mục window_5
files = glob.glob("ml/data/window_5/*.csv")
dfs = []
for f in files:
    df = pd.read_csv(f)
    print(f"Đọc {f}: {len(df)} dòng, nhãn: {df['label'].unique()}")
    dfs.append(df)

df_all = pd.concat(dfs, ignore_index=True)
print(f"\nTổng: {len(df_all)} dòng")
print(df_all['label'].value_counts())

# Undersampling Video_Short_Social nếu quá nhiều
video = df_all[df_all['label'] == 'Video_Short_Social']
other = df_all[df_all['label'] != 'Video_Short_Social']

# Giới hạn Video tối đa gấp 3 lần nhóm lớn thứ hai (ví dụ Generative_AI)
max_video = len(df_all[df_all['label'] == 'Generative_AI']) * 3
if len(video) > max_video:
    video_sampled = video.sample(n=max_video, random_state=42)
    df_all = pd.concat([video_sampled, other], ignore_index=True)
    print(f"\nĐã giảm Video từ {len(video)} xuống {len(video_sampled)}")

# Lưu file cuối
df_all.to_csv("ml/data/balanced/dataset_all_ws5.csv", index=False)
print(f"\nĐã lưu ml/data/balanced/dataset_all_ws5.csv: {len(df_all)} dòng")
print(df_all['label'].value_counts())
