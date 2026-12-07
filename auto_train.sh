#!/bin/bash
echo "Đang chờ build dataset xong..."
# Chờ cho đến khi file dataset.npz được tạo
while [ ! -f data/dataset.npz ]; do
  sleep 10
done
echo "Dataset đã sẵn sàng! Bắt đầu train SupCon..."
rm -rf runs/supcon_bilstm runs/gmm
python3 -u pipeline.py train-supcon --data data/dataset.npz --out runs/supcon_bilstm 2>&1 | tee captures/train_supcon_final.txt

echo "=== TRAIN GMM ==="
python3 -u pipeline.py gmm --encoder runs/supcon_bilstm --data data/dataset.npz --out runs/gmm 2>&1 | tee captures/gmm_final.txt
cat runs/gmm/metrics.json

echo "=== SWEEP ==="
python3 -u pipeline.py sweep --gmm runs/gmm --out runs/sweep
