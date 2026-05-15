"""
╔══════════════════════════════════════════════════════════════╗
║  PHẦN 1.2 — TRÍCH XUẤT DỮ LIỆU TỪ FILE .PCAP              ║
║  Dùng Scapy để đọc file .pcap, parse gói ARP,              ║
║  gán nhãn (label) và lưu ra CSV                             ║
╚══════════════════════════════════════════════════════════════╝

Cách dùng:
    python pcap_extractor.py --normal normal_traffic.pcap \
                              --attack attack_traffic.pcap \
                              --output arp_dataset_raw.csv
"""

import argparse
import csv
import os
from datetime import datetime

# Scapy dùng để đọc và parse gói tin mạng
try:
    from scapy.all import rdpcap, ARP
except ImportError:
    print("[LỖI] Cần cài scapy: pip install scapy")
    exit(1)

import pandas as pd


# ──────────────────────────────────────────────
# HÀM CHÍNH: Parse từng gói ARP từ danh sách packets
# ──────────────────────────────────────────────
def parse_arp_packets(packets, label: int) -> list[dict]:
    """
    Nhận danh sách gói tin Scapy, lọc lấy gói ARP,
    trích xuất các trường quan trọng và gán nhãn.

    Args:
        packets : danh sách gói tin (từ rdpcap hoặc sniff)
        label   : 0 = normal traffic, 1 = ARP spoofing

    Returns:
        Danh sách dict, mỗi dict là một record gói ARP
    """
    records = []
    prev_time = None  # Lưu timestamp gói trước để tính inter_arrival_time

    for pkt in packets:
        # Chỉ xử lý gói có tầng ARP
        if not pkt.haslayer(ARP):
            continue

        arp = pkt[ARP]
        current_time = float(pkt.time)  # Unix timestamp (float)

        # Tính thời gian giữa 2 gói liên tiếp (giây)
        inter_arrival = (current_time - prev_time) if prev_time is not None else 0.0
        prev_time = current_time

        record = {
            "timestamp"         : current_time,
            "datetime"          : datetime.fromtimestamp(current_time).strftime("%Y-%m-%d %H:%M:%S.%f"),
            "opcode"            : int(arp.op),          # 1=ARP Request, 2=ARP Reply
            "sender_ip"         : arp.psrc,             # IP nguồn gửi
            "sender_mac"        : arp.hwsrc,            # MAC nguồn gửi
            "target_ip"         : arp.pdst,             # IP đích
            "target_mac"        : arp.hwdst,            # MAC đích
            "packet_size"       : len(pkt),             # Kích thước gói (bytes)
            "inter_arrival_time": round(inter_arrival, 6),
            # Gratuitous ARP: sender_ip == target_ip (tự quảng bá MAC mới)
            "is_gratuitous"     : int(arp.psrc == arp.pdst),
            "label"             : label                 # 0=normal, 1=attack
        }
        records.append(record)

    return records


# ──────────────────────────────────────────────
# ĐỌC FILE .PCAP VÀ XỬ LÝ
# ──────────────────────────────────────────────
def process_pcap_file(pcap_path: str, label: int) -> list[dict]:
    """Đọc file .pcap và trả về danh sách records đã parse."""
    if not os.path.exists(pcap_path):
        print(f"[CẢNH BÁO] Không tìm thấy file: {pcap_path}")
        return []

    print(f"[INFO] Đang đọc: {pcap_path} (label={label}) ...")
    packets = rdpcap(pcap_path)
    print(f"[INFO] Tổng gói tin: {len(packets)}")

    records = parse_arp_packets(packets, label)
    print(f"[INFO] Gói ARP trích xuất được: {len(records)}")
    return records


# ──────────────────────────────────────────────
# XUẤT RA CSV
# ──────────────────────────────────────────────
def save_to_csv(records: list[dict], output_path: str):
    """Lưu danh sách records ra file CSV."""
    if not records:
        print("[LỖI] Không có dữ liệu để lưu!")
        return

    df = pd.DataFrame(records)

    # Sắp xếp theo thời gian
    df = df.sort_values("timestamp").reset_index(drop=True)

    df.to_csv(output_path, index=False)
    print(f"\n[THÀNH CÔNG] Đã lưu {len(df)} records vào: {output_path}")
    print(f"  - Normal (label=0): {len(df[df['label']==0])}")
    print(f"  - Attack (label=1): {len(df[df['label']==1])}")
    print(f"\nPreview 5 dòng đầu:")
    print(df.head().to_string())


# ──────────────────────────────────────────────
# MAIN
# ──────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        description="Trích xuất gói ARP từ .pcap và tạo dataset CSV"
    )
    parser.add_argument("--normal", type=str, default="normal.pcap",
                        help="File .pcap chứa normal traffic")
    parser.add_argument("--attack", type=str, default="attack.pcap",
                        help="File .pcap chứa ARP spoofing traffic")
    parser.add_argument("--output", type=str, default="arp_dataset_raw.csv",
                        help="File CSV đầu ra")
    args = parser.parse_args()

    all_records = []

    # Xử lý file normal traffic (label=0)
    all_records += process_pcap_file(args.normal, label=0)

    # Xử lý file attack traffic (label=1)
    all_records += process_pcap_file(args.attack, label=1)

    # Lưu ra CSV
    save_to_csv(all_records, args.output)


if __name__ == "__main__":
    main()
