"""Module 5: Dashboard hiển thị kết quả + cảnh báo."""
from collections import Counter
from datetime import datetime

class Dashboard:
    def __init__(self):
        self.predictions = []
        self.start_time = datetime.now()
        self.flow_count = 0
    
    def update(self, flow, label, confidence):
        """Cập nhật dashboard với kết quả mới."""
        self.flow_count += 1
        self.predictions.append(label)
        
        # In kết quả ra màn hình
        print(f"\n{'='*60}")
        print(f"🔹 Flow #{self.flow_count}")
        print(f"   {flow.src_ip}:{flow.src_port} → {flow.dst_ip}:{flow.dst_port}")
        print(f"   Protocol: {'TCP' if flow.protocol == 6 else 'UDP'}")
        print(f"   Packets: {flow.bidirectional_packets} | Bytes: {flow.bidirectional_bytes}")
        print(f"   🎯 Dự đoán: {label} (Độ tự tin: {confidence:.1f}%)")
        
        # Cảnh báo nếu độ tự tin thấp (Reliability-Aware)
        if confidence < 50:
            print(f"   ⚠️ CẢNH BÁO: Độ tự tin thấp! Có thể là Unknown/Lạ.")
        
        print(f"{'='*60}")
    
    def summary(self):
        """In tổng kết cuối cùng."""
        print(f"\n{'#'*60}")
        print(f"📊 TỔNG KẾT PIPELINE")
        print(f"{'#'*60}")
        print(f"Tổng flow xử lý: {self.flow_count}")
        print(f"Phân bố dự đoán: {dict(Counter(self.predictions))}")
        print(f"Thời gian chạy: {(datetime.now() - self.start_time).total_seconds():.2f}s")
        print(f"{'#'*60}")
