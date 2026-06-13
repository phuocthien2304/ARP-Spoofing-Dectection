"""
╔══════════════════════════════════════════════════════════════╗
║  PHẦN 1.2 — SINH DATASET GIẢ LẬP (SYNTHETIC DATA)         ║
║  Dùng khi KHÔNG CÓ môi trường lab thật                     ║
║  Tạo ra dataset ARP realistic đủ để train & test AI        ║
╚══════════════════════════════════════════════════════════════╝

Dataset đầu ra: arp_dataset_raw.csv
    - Tối thiểu 5.000 gói normal (label=0)
    - Tối thiểu 2.000 gói spoofed (label=1)

Cách dùng:
    python generate_dataset.py --normal 5000 --attack 2000 \
                                --output arp_dataset_raw.csv
"""

import argparse
import random
import time
from datetime import datetime, timedelta

import numpy as np
import pandas as pd


# ──────────────────────────────────────────────
# SINH MAC ADDRESS NGẪU NHIÊN
# ──────────────────────────────────────────────
def random_mac(oui_prefix: str = None) -> str:
    """
    Sinh MAC address ngẫu nhiên.
    oui_prefix: 3 byte đầu của vendor (VD: "aa:bb:cc")
    """
    if oui_prefix:
        suffix = [random.randint(0, 255) for _ in range(3)]
        parts = oui_prefix.split(":") + [f"{b:02x}" for b in suffix]
    else:
        parts = [f"{random.randint(0, 255):02x}" for _ in range(6)]
    return ":".join(parts)


# ──────────────────────────────────────────────
# CẤU HÌNH MẠNG GIẢ LẬP
# ──────────────────────────────────────────────
class NetworkTopology:
    """
    Mô phỏng topology mạng LAN nhỏ:
        - 1 gateway
        - 10–20 hosts bình thường
        - 1–3 attacker
    Mỗi host có IP và MAC cố định (trừ attacker sẽ thay đổi MAC).
    """

    def __init__(self, subnet: str = "192.168.1"):
        self.subnet = subnet
        self.gateway_ip  = f"{subnet}.1"
        self.gateway_mac = random_mac("aa:bb:cc")

        # Tạo danh sách host bình thường (IP .10 đến .50)
        self.hosts: dict[str, str] = {}  # {ip: mac}
        for i in range(10, 31):
            ip  = f"{subnet}.{i}"
            mac = random_mac()
            self.hosts[ip] = mac

        # Attacker có IP và MAC thật riêng
        self.attacker_ip  = f"{subnet}.99"
        self.attacker_mac = random_mac("de:ad:be")

        # Target để tấn công (lấy host đầu tiên làm victim)
        self.victim_ip  = f"{subnet}.10"
        self.victim_mac = self.hosts[self.victim_ip]

        print(f"[TOPOLOGY] Gateway   : {self.gateway_ip} → {self.gateway_mac}")
        print(f"[TOPOLOGY] Attacker  : {self.attacker_ip} → {self.attacker_mac}")
        print(f"[TOPOLOGY] Victim    : {self.victim_ip} → {self.victim_mac}")
        print(f"[TOPOLOGY] Hosts     : {len(self.hosts)} thiết bị")


# ──────────────────────────────────────────────
# SINH NORMAL ARP TRAFFIC (label=0)
# ──────────────────────────────────────────────
def generate_normal_traffic(topo: NetworkTopology, n: int,
                              start_time: float) -> list[dict]:
    """
    Sinh n gói ARP bình thường:
        - ARP Request (op=1): host hỏi "ai có IP xxx?"
        - ARP Reply   (op=2): host trả lời với MAC thật
        - Khoảng cách thời gian: phân phối Poisson (giống thực tế)
    """
    records = []
    t = start_time
    host_ips = list(topo.hosts.keys())

    for _ in range(n):
        # Thời gian giữa các gói: Poisson với lambda=0.05s (20 gói/giây bình thường)
        t += np.random.exponential(0.05)

        # Chọn ngẫu nhiên kiểu gói
        op = random.choice([1, 1, 1, 2])  # 75% request, 25% reply (thực tế hơn)

        # Chọn sender ngẫu nhiên trong topology
        sender_ip  = random.choice(host_ips + [topo.gateway_ip])
        sender_mac = topo.hosts.get(sender_ip, topo.gateway_mac)

        if op == 1:  # ARP Request
            # Hỏi MAC của một IP khác trong mạng
            target_ip  = random.choice([x for x in host_ips if x != sender_ip]
                                        + [topo.gateway_ip])
            target_mac = "00:00:00:00:00:00"  # Không biết MAC đích khi request
            is_gratuitous = 0
        else:  # ARP Reply
            # Trả lời cho một request trước đó
            target_ip  = random.choice(host_ips)
            target_mac = topo.hosts.get(target_ip, topo.gateway_mac)
            # Gratuitous ARP hợp lệ: hiếm xảy ra trong normal traffic
            is_gratuitous = int(random.random() < 0.02)
            if is_gratuitous:
                target_ip = sender_ip

        records.append({
            "timestamp"         : round(t, 6),
            "datetime"          : datetime.fromtimestamp(t).strftime("%Y-%m-%d %H:%M:%S.%f"),
            "opcode"            : op,
            "sender_ip"         : sender_ip,
            "sender_mac"        : sender_mac,
            "target_ip"         : target_ip,
            "target_mac"        : target_mac,
            "packet_size"       : random.randint(42, 60),  # ARP packet size thực tế
            "inter_arrival_time": round(np.random.exponential(0.05), 6),
            "is_gratuitous"     : is_gratuitous,
            "label"             : 0  # Normal
        })

    return records


# ──────────────────────────────────────────────
# SINH ARP SPOOFING TRAFFIC (label=1)
# ──────────────────────────────────────────────
def generate_attack_traffic(topo: NetworkTopology, n: int,
                              start_time: float) -> list[dict]:
    """
    Sinh n gói ARP Spoofing giả lập:
    Kịch bản MITM: Attacker nói với victim rằng gateway MAC = attacker MAC
                   Attacker nói với gateway rằng victim MAC = attacker MAC

    Đặc điểm nhận biết:
        - Nhiều ARP Reply không có Request (unsolicited reply)
        - Gateway IP nhưng MAC là của attacker
        - Victim IP nhưng MAC là của attacker
        - Tần suất gói cao (flood)
        - MAC thay đổi liên tục cho cùng 1 IP
    """
    records = []
    t = start_time

    attack_patterns = [
        # Pattern 1: Classic ARP poisoning - flood unsolicited replies
        "unsolicited_flood",
        # Pattern 2: Gratuitous ARP storm
        "gratuitous_storm",
        # Pattern 3: Xen kẽ giữa request giả và reply giả
        "mixed_spoof",
    ]
    pattern = random.choice(attack_patterns)
    print(f"[ATTACK] Đang sinh pattern: {pattern}")

    for i in range(n):
        # Tấn công gửi gói nhanh hơn normal: Exponential(0.005) = 200 gói/giây
        t += np.random.exponential(0.005)

        if pattern == "unsolicited_flood":
            # Attacker liên tục gửi ARP Reply giả mạo
            # Nói với victim: "Tôi là gateway, MAC của tôi là XX:XX:XX (attacker MAC)"
            op         = 2  # Reply
            sender_ip  = topo.gateway_ip       # Giả vờ là gateway
            sender_mac = topo.attacker_mac     # Nhưng dùng MAC của attacker
            target_ip  = topo.victim_ip
            target_mac = topo.victim_mac
            is_gratuitous = 0

        elif pattern == "gratuitous_storm":
            # Attacker gửi Gratuitous ARP với MAC giả
            op         = 2
            # Xen kẽ giả mạo cả gateway lẫn victim
            if i % 2 == 0:
                sender_ip  = topo.gateway_ip
                sender_mac = topo.attacker_mac
            else:
                sender_ip  = topo.victim_ip
                sender_mac = topo.attacker_mac
            target_ip     = sender_ip   # Gratuitous: target = sender
            target_mac    = sender_mac
            is_gratuitous = 1

        else:  # mixed_spoof
            # Xen kẽ request giả và reply giả
            op = random.choice([1, 2, 2])  # Nhiều reply hơn
            if op == 2:
                sender_ip  = random.choice([topo.gateway_ip, topo.victim_ip])
                sender_mac = topo.attacker_mac  # Luôn dùng attacker MAC
                target_ip  = (topo.victim_ip if sender_ip == topo.gateway_ip
                               else topo.gateway_ip)
                target_mac = topo.hosts.get(target_ip, topo.gateway_mac)
                is_gratuitous = 0
            else:
                sender_ip  = topo.attacker_ip
                sender_mac = topo.attacker_mac
                target_ip  = topo.gateway_ip
                target_mac = "00:00:00:00:00:00"
                is_gratuitous = 0

        records.append({
            "timestamp"         : round(t, 6),
            "datetime"          : datetime.fromtimestamp(t).strftime("%Y-%m-%d %H:%M:%S.%f"),
            "opcode"            : op,
            "sender_ip"         : sender_ip,
            "sender_mac"        : sender_mac,
            "target_ip"         : target_ip,
            "target_mac"        : target_mac,
            "packet_size"       : random.randint(42, 60),
            "inter_arrival_time": round(np.random.exponential(0.005), 6),
            "is_gratuitous"     : is_gratuitous,
            "label"             : 1  # Attack
        })

    return records


# ──────────────────────────────────────────────
# TRỘN VÀ XÁO TRỘN DATASET
# ──────────────────────────────────────────────
def build_dataset(normal_records: list[dict],
                   attack_records: list[dict],
                   output_path: str):
    """
    Kết hợp normal + attack, sắp xếp theo thời gian, lưu CSV.
    """
    df_normal = pd.DataFrame(normal_records)
    df_attack = pd.DataFrame(attack_records)
    df = pd.concat([df_normal, df_attack], ignore_index=True)

    # Sắp xếp theo timestamp (giống với thực tế)
    df = df.sort_values("timestamp").reset_index(drop=True)

    # Tính lại inter_arrival_time dựa trên thứ tự thực
    timestamps = df["timestamp"].values
    iat = np.diff(timestamps, prepend=timestamps[0])
    df["inter_arrival_time"] = np.round(iat, 6)

    df.to_csv(output_path, index=False)

    print(f"\n{'='*55}")
    print(f"  DATASET ĐÃ TẠO THÀNH CÔNG")
    print(f"{'='*55}")
    print(f"  File    : {output_path}")
    print(f"  Tổng    : {len(df):,} records")
    print(f"  Normal  : {len(df[df['label']==0]):,} (label=0)")
    print(f"  Attack  : {len(df[df['label']==1]):,} (label=1)")
    print(f"  Cột     : {list(df.columns)}")
    print(f"{'='*55}")
    print(f"\nPreview 5 dòng đầu:")
    print(df.head(5).to_string())
    print(f"\nThống kê:")
    print(df.describe().to_string())
    return df


# ──────────────────────────────────────────────
# MAIN
# ──────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        description="Sinh dataset ARP giả lập để train AI"
    )
    parser.add_argument("--normal", type=int, default=5000,
                        help="Số gói normal (label=0), mặc định: 5000")
    parser.add_argument("--attack", type=int, default=2000,
                        help="Số gói attack (label=1), mặc định: 2000")
    parser.add_argument("--output", type=str, default="data/arp_dataset_raw.csv",
                        help="File CSV đầu ra")
    parser.add_argument("--seed",   type=int, default=42,
                        help="Random seed để tái lập kết quả")
    args = parser.parse_args()

    random.seed(args.seed)
    np.random.seed(args.seed)

    # Thời gian bắt đầu giả lập: hiện tại - 2 tiếng
    base_time = time.time() - 7200

    print("\n[BƯỚC 1] Khởi tạo topology mạng...")
    topo = NetworkTopology(subnet="192.168.1")

    print(f"\n[BƯỚC 2] Sinh {args.normal:,} gói normal traffic...")
    normal_data = generate_normal_traffic(topo, args.normal, base_time)

    # Attack bắt đầu sau khi normal traffic chạy 1 tiếng
    attack_start = base_time + 3600
    print(f"\n[BƯỚC 3] Sinh {args.attack:,} gói attack traffic...")
    attack_data = generate_attack_traffic(topo, args.attack, attack_start)

    print(f"\n[BƯỚC 4] Lưu dataset ra: {args.output}")
    build_dataset(normal_data, attack_data, args.output)


if __name__ == "__main__":
    main()
