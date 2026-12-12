import pandas as pd
import numpy as np
import os

input_file = 'dataset/dataset_final.csv'
if not os.path.exists(input_file):
    print(f'❌ Không tìm thấy file {input_file}')
    exit()

df = pd.read_csv(input_file)
print(f'📥 Đọc file gốc: {len(df):,} flow, {len(df.columns)} cột')

target = 3000
balanced_dfs = []

for cat, group in df.groupby('Category'):
    n = len(group)
    if n > target:
        sampled = group.sample(n=target, random_state=42)
        balanced_dfs.append(sampled)
        print(f'   {cat:20s}: {n:6d} -> {target:6d} (undersample)')
    elif n < target:
        n_aug = target - n
        copies = int(np.ceil(n_aug / n))
        augs = [group]
        num_cols = group.select_dtypes(include=[np.number]).columns
        
        for _ in range(copies):
            copy = group.copy()
            for col in num_cols:
                vals = copy[col].values.astype(float)
                noise = np.random.normal(0, 0.1, len(vals))
                copy[col] = vals * (1 + noise)
                if 'packets' in col or 'duration_ms' in col:
                    copy[col] = copy[col].clip(lower=0).round().astype(int)
                elif 'bytes' in col:
                    copy[col] = copy[col].clip(lower=1).round().astype(int)
                else:
                    copy[col] = copy[col].clip(lower=0)
            augs.append(copy)
        
        group_aug = pd.concat(augs, ignore_index=True).sample(n=target, random_state=42)
        balanced_dfs.append(group_aug)
        print(f'   {cat:20s}: {n:6d} -> {target:6d} (augment)')
    else:
        balanced_dfs.append(group)
        print(f'   {cat:20s}: {n:6d} (giữ nguyên)')

balanced = pd.concat(balanced_dfs, ignore_index=True)

drop_cols = ['Label', 'src_ip', 'dst_ip', 'src_port', 'dst_port', 'sni', 'ndpi_app', 'match_type']
balanced = balanced.drop(columns=[c for c in drop_cols if c in balanced.columns])

num_cols = balanced.select_dtypes(include=[np.number]).columns
balanced[num_cols] = balanced[num_cols].fillna(0)

balanced.to_csv('dataset/dataset_balanced_final.csv', index=False)
print('\n✅ ĐÃ LƯU: dataset/dataset_balanced_final.csv')
print(f'   Tổng flow: {len(balanced):,}')
print('   Phân bố:')
print(balanced['Category'].value_counts().to_string())