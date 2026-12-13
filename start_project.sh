cd DO-AN-TOT--main
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python src/pipeline/web_dashboard.py