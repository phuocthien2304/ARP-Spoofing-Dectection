"""
╔══════════════════════════════════════════════════════════════╗
║  PHẦN 3 — TRÍCH XUẤT ĐẶC TRƯNG (FEATURE ENGINEERING)      ║
║  Trích xuất 8 features từ sliding window 10 giây           ║
║  Input : arp_dataset_raw.csv (từ Phần 1)                   ║
║  Output: arp_features.csv (dùng để train AI ở Phần 5)      ║
╚══════════════════════════════════════════════════════════════╝

8 Features được trích xuất:
    F1  mac_change_count        Số lần MAC thay đổi cho cùng 1 IP
    F2  arp_reply_rate          Tỷ lệ ARP Reply / tổng gói ARP
    F3  unsolicited_reply_count Số Reply không có Request tương ứng
    F4  unique_mac_per_ip       Số MAC duy nhất trên mỗi IP
    F5  ip_mac_conflict_flag    1 nếu IP có ≥2 MAC khác nhau
    F6  time_delta_std          Độ lệch chuẩn thời gian giữa các gói
    F7  gratuitous_arp_count    Số Gratuitous ARP (sender_ip=target_ip)
    F8  packet_rate             Số gói ARP/giây từ một sender

Cách dùng:
    python feature_extractor.py --csv arp_dataset_raw.csv \
                                 --window 10 \
                                 --output arp_features.csv
"""

import argparse
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import List, Dict, Tuple, Optional
import sys
import os

import numpy as np
import pandas as pd


# ══════════════════════════════════════════════
# DATACLASS: Gói ARP (tái sử dụng từ Phần 2)
# ══════════════════════════════════════════════
@dataclass
class ARPPacket:
    timestamp         : float
    datetime_str      : str
    opcode            : int
    sender_ip         : str
    sender_mac        : str
    target_ip         : str
    target_mac        : str
    packet_size       : int
    inter_arrival_time: float
    is_gratuitous     : int
    label             : int  # ground truth để đánh giá


# ══════════════════════════════════════════════
# CLASS CHÍNH: FeatureExtractor
# ══════════════════════════════════════════════
class FeatureExtractor:
    """
    Trích xuất 8 đặc trưng từ sliding window.

    Sliding window = 10 giây:
    ┌─────────────────────────────────────────┐
    │  t-10s ←──── 10 giây ────→ t (hiện tại)│
    │  [pkt1, pkt2, ..., pktN]               │
    └─────────────────────────────────────────┘

    Mỗi window → 1 dòng features trong CSV output.
    Window trượt theo từng gói tin mới.
    """

    def __init__(self, window_seconds: float = 10.0):
        self.window_seconds = window_seconds

        # Theo dõi lịch sử IP→MAC để phát hiện thay đổi
        # {ip: [(mac, timestamp), ...]}
        self.ip_mac_history: Dict[str, List[Tuple[str, float]]] = defaultdict(list)

        # Theo dõi ARP Request chưa có Reply
        # {(sender_ip, target_ip): timestamp} → dùng để phát hiện unsolicited reply
        self.pending_requests: Dict[Tuple[str, str], float] = {}

        # Đếm tổng số features đã trích xuất
        self.total_windows = 0

    def extract(self, window: List[ARPPacket]) -> Optional[dict]:
        """
        Trích xuất 8 features từ 1 sliding window.

        Args:
            window: Danh sách ARPPacket trong 10 giây gần nhất

        Returns:
            Dict chứa 8 features + metadata, hoặc None nếu window rỗng
        """
        if not window:
            return None

        # ── Metadata ──
        window_start = window[0].timestamp
        window_end   = window[-1].timestamp
        window_duration = max(window_end - window_start, 0.001)

        # ── Phân loại gói ──
        requests = [p for p in window if p.opcode == 1]
        replies  = [p for p in window if p.opcode == 2]
        total    = len(window)

        # ── F1: mac_change_count ──
        # Số lần MAC thay đổi cho cùng 1 IP trong window
        mac_change_count = self._count_mac_changes(window)

        # ── F2: arp_reply_rate ──
        # Tỷ lệ ARP Reply / tổng gói ARP
        arp_reply_rate = len(replies) / total if total > 0 else 0.0

        # ── F3: unsolicited_reply_count ──
        # Số ARP Reply không có Request tương ứng trước đó
        unsolicited_reply_count = self._count_unsolicited_replies(window)

        # ── F4: unique_mac_per_ip ──
        # Trung bình số MAC duy nhất trên mỗi IP trong window
        unique_mac_per_ip = self._avg_unique_mac_per_ip(window)

        # ── F5: ip_mac_conflict_flag ──
        # 1 nếu có bất kỳ IP nào có ≥2 MAC khác nhau trong window
        ip_mac_conflict_flag = self._check_ip_mac_conflict(window)

        # ── F6: time_delta_std ──
        # Độ lệch chuẩn thời gian giữa các gói liên tiếp
        time_delta_std = self._calc_time_delta_std(window)

        # ── F7: gratuitous_arp_count ──
        # Số Gratuitous ARP (sender_ip == target_ip)
        gratuitous_arp_count = sum(p.is_gratuitous for p in window)

        # ── F8: packet_rate ──
        # Số gói ARP/giây trung bình từ các sender trong window
        packet_rate = total / window_duration

        # ── Label: majority vote trong window ──
        # Nếu >50% gói là attack → window label = 1
        attack_count = sum(p.label for p in window)
        window_label = 1 if attack_count > total * 0.5 else 0

        self.total_windows += 1

        return {
            # Metadata
            "window_start"          : round(window_start, 3),
            "window_end"            : round(window_end, 3),
            "window_duration_s"     : round(window_duration, 3),
            "packet_count"          : total,
            # 8 Features
            "F1_mac_change_count"        : mac_change_count,
            "F2_arp_reply_rate"          : round(arp_reply_rate, 4),
            "F3_unsolicited_reply_count" : unsolicited_reply_count,
            "F4_unique_mac_per_ip"       : round(unique_mac_per_ip, 4),
            "F5_ip_mac_conflict_flag"    : ip_mac_conflict_flag,
            "F6_time_delta_std"          : round(time_delta_std, 6),
            "F7_gratuitous_arp_count"    : gratuitous_arp_count,
            "F8_packet_rate"             : round(packet_rate, 4),
            # Ground truth label
            "label"                 : window_label,
            "attack_ratio"          : round(attack_count / total, 4)
        }

    # ─────────────────────────────────────────
    # CÁC HÀM TÍNH TỪNG FEATURE
    # ─────────────────────────────────────────

    def _count_mac_changes(self, window: List[ARPPacket]) -> int:
        """
        F1: Đếm số lần MAC thay đổi cho cùng 1 IP trong window.
        Ví dụ: 192.168.1.1 có MAC aa:bb rồi đổi thành de:ad → count = 1
        """
        # Xây dựng lịch sử IP→MAC CHỈ trong window này
        local_history: Dict[str, str] = {}  # {ip: last_mac}
        changes = 0

        for pkt in window:
            ip  = pkt.sender_ip
            mac = pkt.sender_mac

            # Bỏ qua IP/MAC không hợp lệ
            if ip in ("0.0.0.0", "") or mac in ("00:00:00:00:00:00", ""):
                continue

            if ip not in local_history:
                local_history[ip] = mac
            elif local_history[ip] != mac:
                changes += 1
                local_history[ip] = mac  # Cập nhật MAC mới nhất

        return changes

    def _count_unsolicited_replies(self, window: List[ARPPacket]) -> int:
        """
        F3: Đếm ARP Reply không có Request tương ứng.

        Logic:
        - Quét window từ đầu, ghi lại các Request: (target_ip) → đã hỏi
        - Nếu gặp Reply mà không có Request tương ứng trước đó → unsolicited
        """
        # Tập hợp các IP đã được hỏi (qua ARP Request)
        asked_ips = set()
        unsolicited = 0

        for pkt in window:
            if pkt.opcode == 1:  # ARP Request
                # Host hỏi MAC của target_ip
                asked_ips.add(pkt.target_ip)
            elif pkt.opcode == 2:  # ARP Reply
                # Reply từ sender_ip → nếu sender_ip chưa được hỏi = unsolicited
                if pkt.sender_ip not in asked_ips:
                    unsolicited += 1

        return unsolicited

    def _avg_unique_mac_per_ip(self, window: List[ARPPacket]) -> float:
        """
        F4: Trung bình số MAC duy nhất trên mỗi IP trong window.
        Normal: mỗi IP chỉ có 1 MAC → F4 ≈ 1.0
        Attack: gateway IP có 2 MAC (thật + giả) → F4 > 1.0
        """
        ip_macs: Dict[str, set] = defaultdict(set)

        for pkt in window:
            ip  = pkt.sender_ip
            mac = pkt.sender_mac
            if ip not in ("0.0.0.0", "") and mac not in ("00:00:00:00:00:00", ""):
                ip_macs[ip].add(mac)

        if not ip_macs:
            return 1.0

        unique_counts = [len(macs) for macs in ip_macs.values()]
        return float(np.mean(unique_counts))

    def _check_ip_mac_conflict(self, window: List[ARPPacket]) -> int:
        """
        F5: Flag = 1 nếu có BẤT KỲ IP nào có ≥2 MAC khác nhau trong window.
        Đây là dấu hiệu rõ ràng nhất của ARP Spoofing.
        """
        ip_macs: Dict[str, set] = defaultdict(set)

        for pkt in window:
            ip  = pkt.sender_ip
            mac = pkt.sender_mac
            if ip not in ("0.0.0.0", "") and mac not in ("00:00:00:00:00:00", ""):
                ip_macs[ip].add(mac)

        # Trả về 1 nếu có IP nào có ≥2 MAC
        for ip, macs in ip_macs.items():
            if len(macs) >= 2:
                return 1
        return 0

    def _calc_time_delta_std(self, window: List[ARPPacket]) -> float:
        """
        F6: Độ lệch chuẩn thời gian giữa các gói liên tiếp.
        Normal: gói đến ngẫu nhiên → std cao
        Attack: flood đều đặn → std thấp (rất đều)
        """
        if len(window) < 2:
            return 0.0

        timestamps = [p.timestamp for p in window]
        deltas = np.diff(timestamps)  # Hiệu thời gian giữa các gói liên tiếp

        return float(np.std(deltas)) if len(deltas) > 0 else 0.0


# ══════════════════════════════════════════════
# SLIDING WINDOW PROCESSOR
# ══════════════════════════════════════════════
def process_with_sliding_window(packets: List[ARPPacket],
                                 window_seconds: float = 10.0,
                                 step_packets: int = 50) -> pd.DataFrame:
    """
    Xử lý toàn bộ dataset với sliding window.

    Cơ chế:
    - Dùng deque để giữ các gói trong window hiện tại
    - Mỗi khi thêm gói mới → xóa các gói cũ hơn 10 giây
    - Mỗi step_packets gói → trích xuất features 1 lần

    Args:
        packets      : Danh sách ARPPacket đã sắp xếp theo timestamp
        window_seconds: Kích thước window (giây)
        step_packets : Trích xuất features sau mỗi N gói

    Returns:
        DataFrame chứa features của tất cả windows
    """
    extractor = FeatureExtractor(window_seconds)
    window    = deque()  # Sliding window hiện tại
    all_features = []

    print(f"\n[INFO] Bắt đầu sliding window (window={window_seconds}s, "
          f"step={step_packets} gói)...")
    print(f"[INFO] Tổng gói cần xử lý: {len(packets):,}\n")

    for i, pkt in enumerate(packets):
        # Thêm gói mới vào window
        window.append(pkt)

        # Xóa các gói cũ hơn window_seconds khỏi đầu deque
        while window and (pkt.timestamp - window[0].timestamp) > window_seconds:
            window.popleft()

        # Trích xuất features mỗi step_packets gói
        # Hoặc khi đây là gói cuối cùng
        if (i + 1) % step_packets == 0 or i == len(packets) - 1:
            features = extractor.extract(list(window))
            if features:
                all_features.append(features)

        # In tiến độ
        if (i + 1) % 1000 == 0:
            pct = (i + 1) / len(packets) * 100
            print(f"[PROGRESS] {i+1:,}/{len(packets):,} gói "
                  f"({pct:.1f}%) | Windows tạo ra: {len(all_features)}")

    print(f"\n[INFO] Tổng windows đã xử lý: {len(all_features)}")
    return pd.DataFrame(all_features)


# ══════════════════════════════════════════════
# ĐỌC CSV & PARSE
# ══════════════════════════════════════════════
def load_packets_from_csv(csv_path: str) -> List[ARPPacket]:
    """Đọc file CSV và chuyển thành danh sách ARPPacket."""
    df = pd.read_csv(csv_path)
    df = df.sort_values("timestamp").reset_index(drop=True)

    packets = []
    for _, row in df.iterrows():
        pkt = ARPPacket(
            timestamp          = float(row["timestamp"]),
            datetime_str       = str(row["datetime"]),
            opcode             = int(row["opcode"]),
            sender_ip          = str(row["sender_ip"]),
            sender_mac         = str(row["sender_mac"]).lower(),
            target_ip          = str(row["target_ip"]),
            target_mac         = str(row["target_mac"]).lower(),
            packet_size        = int(row["packet_size"]),
            inter_arrival_time = float(row["inter_arrival_time"]),
            is_gratuitous      = int(row["is_gratuitous"]),
            label              = int(row["label"])
        )
        packets.append(pkt)

    print(f"[INFO] Đã load {len(packets):,} gói từ {csv_path}")
    return packets


# ══════════════════════════════════════════════
# PHÂN TÍCH & IN THỐNG KÊ FEATURES
# ══════════════════════════════════════════════
def print_feature_stats(df: pd.DataFrame):
    """In thống kê so sánh features giữa normal và attack windows."""

    feature_cols = [c for c in df.columns if c.startswith("F")]

    print(f"\n{'═'*70}")
    print(f"  THỐNG KÊ 8 FEATURES — SO SÁNH NORMAL vs ATTACK")
    print(f"{'═'*70}")

    df_normal = df[df["label"] == 0]
    df_attack = df[df["label"] == 1]

    print(f"  Windows Normal : {len(df_normal):,}")
    print(f"  Windows Attack : {len(df_attack):,}")
    print(f"\n  {'Feature':<30} {'Normal (mean)':<16} {'Attack (mean)':<16} {'Khác biệt'}")
    print(f"  {'─'*30} {'─'*16} {'─'*16} {'─'*15}")

    for col in feature_cols:
        n_mean = df_normal[col].mean() if len(df_normal) > 0 else 0
        a_mean = df_attack[col].mean() if len(df_attack) > 0 else 0
        diff   = "↑ Attack cao hơn" if a_mean > n_mean else "↓ Attack thấp hơn"
        print(f"  {col:<30} {n_mean:<16.4f} {a_mean:<16.4f} {diff}")

    print(f"{'═'*70}\n")


# ══════════════════════════════════════════════
# MAIN
# ══════════════════════════════════════════════
def main():
    parser = argparse.ArgumentParser(
        description="Phần 3: Trích xuất 8 features từ sliding window ARP"
    )
    parser.add_argument("--csv",    type=str, default="data/arp_dataset_raw.csv",
                        help="File CSV từ Phần 1")
    parser.add_argument("--window", type=float, default=10.0,
                        help="Kích thước sliding window (giây), mặc định: 10")
    parser.add_argument("--step",   type=int, default=50,
                        help="Trích xuất features mỗi N gói, mặc định: 50")
    parser.add_argument("--output", type=str, default="data/arp_features.csv",
                        help="File CSV output chứa features")
    args = parser.parse_args()

    print("\n" + "═"*70)
    print("  PHẦN 3 — FEATURE ENGINEERING")
    print("  Sliding Window ARP Feature Extraction")
    print("═"*70)

    # Bước 1: Load dữ liệu
    packets = load_packets_from_csv(args.csv)

    # Bước 2: Trích xuất features với sliding window
    df_features = process_with_sliding_window(
        packets,
        window_seconds=args.window,
        step_packets=args.step
    )

    # Bước 3: In thống kê
    print_feature_stats(df_features)

    # Bước 4: Lưu ra CSV
    df_features.to_csv(args.output, index=False)

    print(f"[✓] Đã lưu {len(df_features):,} windows vào: {args.output}")
    print(f"\nCác cột trong file output:")
    for col in df_features.columns:
        print(f"  - {col}")

    # Bước 5: Preview
    print(f"\nPreview 5 dòng đầu (chỉ features):")
    feature_cols = [c for c in df_features.columns if c.startswith("F")] + ["label"]
    print(df_features[feature_cols].head().to_string())

    return df_features


if __name__ == "__main__":
    main()
