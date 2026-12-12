import os
import sys
import time
import pandas as pd
import subprocess
import psutil
import warnings
from flask import Flask, render_template_string, request

sys.path.insert(0, os.path.dirname(__file__))
from common import REQUIRED_FEATURES, predict_dataframe, BASE_DIR

warnings.filterwarnings("ignore")

app = Flask(__name__)
app.config['UPLOAD_FOLDER'] = 'uploads'
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

FEATURE_SCRIPT = os.path.join(BASE_DIR, "src", "pipeline", "pcap_to_ml.py")

# --- GIAO DIỆN CHUẨN SHADCN/UI ---
HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="vi">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Edge AI NIDS</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <style>
        @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap');
        body { font-family: 'Inter', sans-serif; background-color: #fafafa; color: #09090b; }
        .shad-card { background: white; border: 1px solid #e4e4e7; border-radius: 0.75rem; box-shadow: 0 1px 3px rgba(0,0,0,0.05); }
        .shad-btn { background: #18181b; color: white; border-radius: 0.5rem; font-weight: 500; transition: all 0.2s; }
        .shad-btn:hover { background: #27272a; }
        .shad-btn-outline { background: white; border: 1px solid #e4e4e7; color: #18181b; border-radius: 0.5rem; font-weight: 500; }
        .shad-btn-outline:hover { background: #f4f4f5; }
        .shad-badge { padding: 0.125rem 0.625rem; border-radius: 9999px; font-size: 0.75rem; font-weight: 600; border: 1px solid transparent; }
        .badge-default { background: #f4f4f5; color: #18181b; }
        .badge-danger { background: #fef2f2; color: #dc2626; border-color: #fecaca; }
        .shad-table th { text-align: left; padding: 0.75rem 1rem; font-weight: 500; color: #71717a; border-bottom: 1px solid #e4e4e7; }
        .shad-table td { padding: 1rem; border-bottom: 1px solid #e4e4e7; font-size: 0.875rem; }
        .shad-table tr:last-child td { border-bottom: none; }
        .shad-table tr:hover { background-color: #f4f4f5; }
        input[type="file"]::file-selector-button {
            margin-right: 1rem;
            padding: 0.5rem 1rem;
            border-radius: 0.5rem;
            border: 1px solid #e4e4e7;
            background: white;
            color: #18181b;
            font-weight: 500;
            cursor: pointer;
            transition: all 0.2s;
        }
        input[type="file"]::file-selector-button:hover { background: #f4f4f5; }
    </style>
</head>
<body class="min-h-screen p-8">
    <div class="max-w-6xl mx-auto">
        
        <!-- Header -->
        <div class="mb-10 text-center">
            <h1 class="text-4xl font-bold tracking-tight mb-2">Network Traffic Classifier</h1>
            <p class="text-zinc-500">Hệ thống phân tích lưu lượng mạng thời gian thực sử dụng Edge AI</p>
        </div>

        <!-- Upload Card -->
        <div class="shad-card p-8 mb-8 flex flex-col items-center justify-center border-dashed border-2">
            <form method="POST" enctype="multipart/form-data" class="w-full flex flex-col items-center gap-6">
                <div class="w-full max-w-md">
                    <input type="file" name="pcap_file" accept=".pcap,.pcapng" required 
                           class="block w-full text-sm text-zinc-500 file:mr-4 file:py-2 file:px-4 file:rounded-lg file:border-0 file:text-sm file:font-semibold file:bg-zinc-100 file:text-zinc-700 hover:file:bg-zinc-200 cursor-pointer">
                </div>
                <button type="submit" class="shad-btn px-8 py-2.5 w-full max-w-xs">
                    Bắt đầu Phân tích
                </button>
            </form>
        </div>

        <!-- Alerts -->
        {% if status %}
            <div class="mb-8 p-4 rounded-lg flex items-center justify-center border {{ 'bg-red-50 text-red-600 border-red-200' if status_type == 'error' else 'bg-green-50 text-green-700 border-green-200' }}">
                <span class="font-medium">{{ status }}</span>
            </div>
        {% endif %}

        <!-- Metrics Dashboard -->
        {% if perf_info %}
            <div class="grid grid-cols-1 md:grid-cols-4 gap-4 mb-8">
                <div class="shad-card p-6">
                    <p class="text-sm font-medium text-zinc-500 mb-2">Tổng số Flows</p>
                    <h3 class="text-3xl font-bold">{{ perf_info.flows }}</h3>
                </div>
                <div class="shad-card p-6">
                    <p class="text-sm font-medium text-zinc-500 mb-2">Thời gian xử lý</p>
                    <h3 class="text-3xl font-bold">{{ perf_info.time }}<span class="text-lg text-zinc-400">s</span></h3>
                </div>
                <div class="shad-card p-6">
                    <p class="text-sm font-medium text-zinc-500 mb-2">RAM tiêu thụ</p>
                    <h3 class="text-3xl font-bold">{{ perf_info.ram }}<span class="text-lg text-zinc-400">MB</span></h3>
                </div>
                <div class="shad-card p-6">
                    <p class="text-sm font-medium text-zinc-500 mb-2">CPU</p>
                    <h3 class="text-3xl font-bold">{{ perf_info.cpu }}<span class="text-lg text-zinc-400">%</span></h3>
                </div>
            </div>
        {% endif %}

        <!-- Results Table -->
        {% if results %}
            <div class="shad-card overflow-hidden">
                <div class="p-6 border-b border-zinc-200">
                    <h2 class="text-xl font-semibold">Kết quả phân tích</h2>
                    <p class="text-sm text-zinc-500 mt-1">Dự đoán cho từng luồng mạng (>10 packets)</p>
                </div>
                <div class="overflow-x-auto">
                    <table class="w-full shad-table">
                        <thead class="bg-zinc-50">
                            <tr>
                                <th>ID</th>
                                <th>IP Nguồn</th>
                                <th>IP Đích</th>
                                <th>Packets</th>
                                <th>Phân loại (Dự đoán)</th>
                                <th class="text-right">Độ tự tin</th>
                            </tr>
                        </thead>
                        <tbody class="divide-y divide-zinc-200 bg-white">
                            {% for row in results %}
                            <tr>
                                <td class="text-zinc-500 font-mono text-xs">#{{ loop.index }}</td>
                                <td class="font-mono text-zinc-700">{{ row.src_ip }}</td>
                                <td class="font-mono text-zinc-700">{{ row.dst_ip }}</td>
                                <td class="font-medium">{{ row.packets }}</td>
                                <td>
                                    {% if row.conf < 50 %}
                                        <span class="shad-badge badge-danger">⚠️ {{ row.label }}</span>
                                    {% else %}
                                        <span class="shad-badge badge-default">{{ row.label }}</span>
                                    {% endif %}
                                </td>
                                <td class="text-right font-mono {{ 'text-red-500 font-bold' if row.conf < 50 else 'text-zinc-500' }}">
                                    {{ "%.1f"|format(row.conf) }}%
                                </td>
                            </tr>
                            {% endfor %}
                        </tbody>
                    </table>
                </div>
            </div>
        {% endif %}
    </div>
</body>
</html>
"""

@app.route('/', methods=['GET', 'POST'])
def index():
    if request.method == 'POST':
        file = request.files.get('pcap_file')
        if not file or file.filename == '':
            return render_template_string(HTML_TEMPLATE, status="Vui lòng chọn file PCAP!", status_type="error")

        pcap_path = os.path.join(app.config['UPLOAD_FOLDER'], file.filename)
        file.save(pcap_path)

        try:
            start_time = time.time()
            process = psutil.Process(os.getpid())
            ram_before = process.memory_info().rss / (1024 * 1024)

            temp_csv = "temp_web_output.csv"
            if os.path.exists(temp_csv): os.remove(temp_csv)
            
            cmd = f'python3 "{FEATURE_SCRIPT}" "{pcap_path}" Unknown --csv-out "{temp_csv}"'
            subprocess.run(cmd, shell=True, capture_output=True, text=True)

            if not os.path.exists(temp_csv):
                return render_template_string(HTML_TEMPLATE, status="Lỗi trích xuất file PCAP.", status_type="error")

            df = pd.read_csv(temp_csv)
            if "bidirectional_packets" in df.columns:
                df = df[df["bidirectional_packets"] > 10].copy()

            if len(df) == 0:
                return render_template_string(HTML_TEMPLATE, status="Không có luồng nào > 10 packets.", status_type="error")

            labels, confs = predict_dataframe(df)

            results = []
            for i, (idx, row) in enumerate(df.iterrows()):
                results.append({
                    "src_ip": row.get("src_ip", "N/A"),
                    "dst_ip": row.get("dst_ip", "N/A"),
                    "packets": int(row.get("bidirectional_packets", 0)),
                    "label": labels[i],
                    "conf": confs[i]
                })

            end_time = time.time()
            total_time = end_time - start_time
            ram_after = process.memory_info().rss / (1024 * 1024)
            
            perf_info = {
                "flows": f"{len(df):,}",
                "time": f"{total_time:.2f}",
                "ram": f"{ram_after - ram_before:.2f}",
                "cpu": f"{psutil.cpu_percent()}"
            }

            if os.path.exists(temp_csv): os.remove(temp_csv)
            os.remove(pcap_path)

            return render_template_string(
                HTML_TEMPLATE,
                status="Phân tích hoàn tất thành công.",
                status_type="success",
                results=results,
                perf_info=perf_info
            )

        except Exception as e:
            return render_template_string(HTML_TEMPLATE, status=f"Lỗi: {e}", status_type="error")

    return render_template_string(HTML_TEMPLATE)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=False)
