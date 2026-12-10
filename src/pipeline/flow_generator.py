"""Module 2: Gom gói tin thành flow (dùng NFStream)."""
from nfstream import NFStreamer

def generate_flows(pcap_file):
    """Generator: gom gói tin thành các flow."""
    print(f"🔄 Gom flow từ: {pcap_file}")
    streamer = NFStreamer(
        source=pcap_file,
        statistical_analysis=True,
        idle_timeout=1,
        active_timeout=5,
        n_dissections=0
    )
    for flow in streamer:
        yield flow

if __name__ == "__main__":
    # Test module 2
    for i, flow in enumerate(generate_flows("facebook_15min.pcap")):
        if i < 3:
            print(f"Flow {i}: {flow.src_ip}:{flow.src_port} -> {flow.dst_ip}:{flow.dst_port}")
