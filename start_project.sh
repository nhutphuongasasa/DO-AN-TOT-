
#!/bin/bash
set -e

cd "$(dirname "$0")"

echo "======================================"
echo "       EDGE AI PROJECT"
echo "======================================"

# 1. Kiem tra Python
if ! command -v python3 >/dev/null 2>&1; then
    echo "[ERROR] Chua cai dat Python 3"
    exit 1
fi

# 2. Tao moi truong ao
if [ ! -x ".venv/bin/python" ]; then
    echo "[1/5] Tao virtual environment..."
    python3 -m venv .venv
fi

PYTHON=".venv/bin/python"

# 3. Cap nhat pip
echo "[2/5] Cap nhat pip..."
"$PYTHON" -m pip install --upgrade pip

# 4. Quet va cai dat dependencies
echo "[3/5] Cai dat dependencies..."

if [ ! -f requirements.txt ]; then
    echo "[INFO] Dang quet cac package Python..."

    "$PYTHON" -m pip install pipreqs

    "$PYTHON" -m pipreqs.pipreqs . \
        --force \
        --ignore .venv,venv,__pycache__

fi

"$PYTHON" -m pip install -r requirements.txt

# 5. Khoa phien ban sklearn tuong thich model
echo "[4/5] Kiem tra Scikit-learn..."

"$PYTHON" -m pip install "scikit-learn==1.9.1"

# Kiem tra phien ban
"$PYTHON" -c "import sklearn; print('Scikit-learn:', sklearn.__version__)"

# Kiem tra file Dashboard
if [ ! -f "src/pipeline/web_dashboard.py" ]; then
    echo "[ERROR] Khong tim thay web_dashboard.py"
    exit 1
fi

# 6. Khoi dong Dashboard
echo "[5/5] Khoi dong Edge AI Dashboard..."

exec "$PYTHON" src/pipeline/web_dashboard.py
