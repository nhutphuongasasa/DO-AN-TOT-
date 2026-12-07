# src/pipeline/config.py
import os

# Lùi 2 cấp để về thư mục gốc DO-AN-TOT-
BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

MODEL_DIR = os.path.join(BASE_DIR, "runs", "supcon_balanced")
DATA_PATH = os.path.join(BASE_DIR, "features", "dataset_balanced.npz")

N_PACKETS = 40
MIN_PACKETS = 20