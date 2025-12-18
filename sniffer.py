from scapy.all import sniff, IP, TCP, UDP
from datetime import datetime
import csv
import os

OUTPUT_FILE = "captured_packets.csv"

def ensure_csv_header():
    if not os.path.exists(OUTPUT_FILE):
        with open(OUTPUT_FILE, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["time", "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "length"])

def log_packet(row):
    with open(OUTPUT_FILE, "a", newline="", encoding="utf-8") as f:
        csv.writer(f).writerow(row)

def handle_packet(pkt):
    if IP not in pkt:
        return

    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    src_ip = pkt[IP].src
    dst_ip = pkt[IP].dst
    length = len(pkt)

    protocol = "OTHER"
    src_port = ""
    dst_port = ""

    if TCP in pkt:
        protocol = "TCP"
        src_port = pkt[TCP].sport
        dst_port = pkt[TCP].dport
    elif UDP in pkt:
        protocol = "UDP"
        src_port = pkt[UDP].sport
        dst_port = pkt[UDP].dport

    print(f"[{now}] {protocol} {src_ip}:{src_port} -> {dst_ip}:{dst_port} | len={length}")
    log_packet([now, src_ip, src_port, dst_ip, dst_port, protocol, length])

def main():
    print("=== CodeAlpha: Basic Network Sniffer ===")
    print("Run as Administrator (Windows) or sudo (Linux).")
    print(f"Logging to: {OUTPUT_FILE}\n")

    ensure_csv_header()
    sniff(prn=handle_packet, store=False)

if __name__ == "__main__":
    main()
