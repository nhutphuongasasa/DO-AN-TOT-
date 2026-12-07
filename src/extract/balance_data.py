import numpy as np
import os
from collections import Counter
import random

def augment_translate(feat, n_steps=5):
    """Dịch chuyển chuỗi thời gian (Translation Augmentation) theo bài báo"""
    n = np.random.randint(1, n_steps + 1)
    direction = np.random.choice([-1, 1])
    out = feat.copy()
    if direction == 1:  # Dịch sang phải
        out[n:] = feat[:-n]
        out[:n] = feat[0]
    else:               # Dịch sang trái
        out[:-n] = feat[n:]
        out[-n:] = 0.0
    return out

def main():
    # old_file = "features/dataset.npz"
    # new_file = "features/dataset_balanced.npz"
    old_file = "features/dataset_v2.npz"
    new_file = "features/dataset_v2_balanced.npz"

    if not os.path.exists(old_file):
        print(f"❌ Không tìm thấy file {old_file}.")
        return

    print(f"Đang đọc file: {old_file}...")
    d = np.load(old_file, allow_pickle=True)
    
    # Lấy dữ liệu Train
    X_train = d["X_train"]
    y_train = d["y_train"]
    sess_train = d["session_train"]
    src_train = d["src_train"]
    
    # Lấy dữ liệu Test (giữ nguyên)
    X_test, y_test = d["X_test"], d["y_test"]
    src_test, sess_test = d["src_test"], d["session_test"]

    # 1. Tìm class có số lượng mẫu lớn nhất
    cnt = Counter(y_train)
    max_cnt = max(cnt.values())
    print(f"\nSố lượng Train ban đầu: {dict(cnt)}")
    print(f"👉 Mục tiêu: Mỗi class sẽ có {max_cnt} mẫu.\n")

    # Khởi tạo mảng chứa dữ liệu mới
    X_aug = list(X_train)
    y_aug = list(y_train)
    sess_aug = list(sess_train)
    src_aug = list(src_train)

    # 2. Duyệt từng class
    for cls in cnt.keys():
        current_count = cnt[cls]
        if current_count >= max_cnt:
            continue # Class này đã đủ hoặc dư, không cần tạo thêm

        print(f"Đang tạo thêm mẫu cho class '{cls}' (hiện có {current_count}, cần {max_cnt})...")
        
        # Lấy ra danh sách các chỉ số (index) của các flow thuộc class này
        idx_list = [i for i, label in enumerate(y_train) if label == cls]
        
        # 3. Vòng lặp tạo mẫu cho đến khi ĐỦ thì DỪNG (break)
        while current_count < max_cnt:
            # Chọn ngẫu nhiên 1 flow gốc
            random_idx = random.choice(idx_list)
            
            # Tạo mẫu ảo bằng cách dịch chuyển
            feat_original = X_train[random_idx]
            feat_aug = augment_translate(feat_original)
            
            # Thêm vào danh sách
            X_aug.append(feat_aug)
            y_aug.append(cls)
            sess_aug.append(sess_train[random_idx]) # Giữ nguyên session
            src_aug.append(src_train[random_idx])
            
            current_count += 1

    # Chuyển lại thành numpy array
    X_train_final = np.stack(X_aug)
    y_train_final = np.array(y_aug)
    sess_train_final = np.array(sess_aug)
    src_train_final = np.array(src_aug)

    # Xáo trộn lại dữ liệu Train (quan trọng: để các mẫu ảo không nằm cuối mảng)
    print("\nĐang xáo trộn lại dữ liệu Train...")
    indices = np.arange(len(X_train_final))
    np.random.shuffle(indices)
    
    X_train_final = X_train_final[indices]
    y_train_final = y_train_final[indices]
    sess_train_final = sess_train_final[indices]
    src_train_final = src_train_final[indices]

    # Lưu ra file mới
    np.savez_compressed(new_file,
        X_train=X_train_final, y_train=y_train_final, src_train=src_train_final,
        X_test=X_test, y_test=y_test, src_test=src_test,
        session_train=sess_train_final, session_test=sess_test)
    
    print(f"\n✅ Đã tạo xong file: {new_file}")
    print(f"Số lượng Train mới: {dict(Counter(y_train_final))}")
    print(f"Số lượng Test (giữ nguyên): {dict(Counter(y_test))}")

if __name__ == "__main__":
    main()