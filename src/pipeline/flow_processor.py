# src/pipeline/flow_processor.py
import subprocess

def get_label_from_sni(sni):
    if not sni: return "background"
    sni = sni.lower()
    if any(x in sni for x in ["chatgpt", "openai", "oaistatic", "oaiusercontent", "claude", "anthropic", "gemini"]):
        return "ai_chatbot"
    elif any(x in sni for x in ["tiktok", "reels", "byteoversea"]):
        return "short_video"
    elif any(x in sni for x in ["youtube", "googlevideo", "twitch"]):
        return "video_streaming"
    elif any(x in sni for x in ["facebook", "instagram", "fbcdn"]):
        return "social_media"
    elif any(x in sni for x in ["meet.google", "zoom"]):
        return "video_conference"
    else:
        return "background"

def extract_flows(pcap_path):
    out = subprocess.run(
        ["tshark", "-r", pcap_path, "-T", "fields", "-e", "tcp.stream", "-e", "udp.stream"],
        capture_output=True, text=True).stdout
    flows = set()
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) >= 2:
            tcp, udp = parts[0], parts[1]
            if tcp: flows.add(("tcp", tcp))
            elif udp: flows.add(("udp", udp))
    return flows

def split_flow_to_file(pcap_path, proto, sid, output_file):
    subprocess.run(
        ["tshark", "-r", pcap_path, "-Y", f"{proto}.stream=={sid}", "-w", output_file],
        capture_output=True
    )

def get_sni_from_flow(flow_file):
    out = subprocess.run(
        ["tshark", "-r", flow_file, "-Y", "tls.handshake.type == 1",
         "-T", "fields", "-e", "tls.handshake.extensions_server_name"],
        capture_output=True, text=True).stdout.strip()
    return out