"""Module 1: Đọc gói tin từ file pcap (thay vì card mạng)."""
import pyshark

def read_pcap(pcap_file):
    """Generator: đọc từng gói tin từ pcap như thể đang live."""
    print(f"📖 Đọc pcap: {pcap_file}")
    cap = pyshark.FileCapture(pcap_file, use_json=True)
    for i, pkt in enumerate(cap):
        yield pkt
    cap.close()

if __name__ == "__main__":
    # Test module 1
    for i, pkt in enumerate(read_pcap("facebook_15min.pcap")):
        if i < 5:
            print(f"Packet {i}: {pkt}")
