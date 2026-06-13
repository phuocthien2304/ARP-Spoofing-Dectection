"""
╔══════════════════════════════════════════════════════════════╗
║  PHẦN 2 — PHÂN TÍCH GÓI ARP & XÂY DỰNG BẢNG IP–MAC        ║
║  2.1 Parse gói ARP từ CSV (dữ liệu thật từ Phần 1)         ║
║  2.2 Xây dựng bảng IP–MAC động theo thời gian              ║
╚══════════════════════════════════════════════════════════════╝

Cách dùng:
    python arp_ipmac_table.py --csv arp_dataset_raw.csv
"""

import argparse
import json
import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from typing import List, Dict, Tuple

import pandas as pd
import numpy as np


# ══════════════════════════════════════════════
# DATACLASS: Đại diện cho 1 gói ARP
# ══════════════════════════════════════════════
@dataclass
class ARPPacket:
    """Cấu trúc dữ liệu của 1 gói ARP đã parse."""
    timestamp         : float
    datetime_str      : str
    opcode            : int    # 1=Request, 2=Reply
    sender_ip         : str
    sender_mac        : str
    target_ip         : str
    target_mac        : str
    packet_size       : int
    inter_arrival_time: float
    is_gratuitous     : int    # 1 nếu sender_ip == target_ip
    label             : int    # 0=normal, 1=attack (dùng để đánh giá)


# ══════════════════════════════════════════════
# 2.1 PARSE GÓI ARP TỪ FILE CSV
# ══════════════════════════════════════════════
def parse_arp_from_csv(csv_path: str) -> List[ARPPacket]:
    """
    Đọc file CSV từ Phần 1 và chuyển thành danh sách ARPPacket.
    Sắp xếp theo timestamp để xử lý đúng thứ tự thời gian.
    """
    print(f"[INFO] Đang đọc file: {csv_path}")
    df = pd.read_csv(csv_path)

    # Sắp xếp theo thời gian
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

    print(f"[INFO] Tổng gói ARP đã parse: {len(packets):,}")
    print(f"  - Normal (label=0): {sum(1 for p in packets if p.label==0):,}")
    print(f"  - Attack (label=1): {sum(1 for p in packets if p.label==1):,}")
    return packets


# ══════════════════════════════════════════════
# 2.2 BẢNG IP–MAC ĐỘNG
# ══════════════════════════════════════════════
class IPMACTable:
    """
    Bảng IP–MAC động theo thời gian.

    Cấu trúc nội bộ:
        table = {
            "192.168.1.1": [
                ("aa:bb:cc:dd:ee:ff", 1700000000.0),  # (mac, timestamp)
                ("de:ad:be:ef:00:01", 1700000010.0),  # MAC mới → suspicious!
            ],
            ...
        }

    Mỗi khi IP có MAC mới khác MAC đã biết → ghi log cảnh báo.
    """

    def __init__(self, log_path: str = "ipmac_changes.jsonl"):
        # Bảng chính: {ip: [(mac, timestamp), ...]}
        self.table: Dict[str, List[Tuple[str, float]]] = defaultdict(list)

        # Log file ghi mỗi khi phát hiện MAC thay đổi
        self.log_path = log_path
        self.log_file = open(log_path, "w", encoding="utf-8")

        # Đếm số lần thay đổi MAC (để thống kê)
        self.change_count = 0
        self.total_packets = 0

        # Thời điểm snapshot cuối (mỗi 5 giây in 1 lần)
        self.last_snapshot_time = 0.0

        print(f"[INFO] IPMACTable khởi tạo — log: {log_path}")

    def update(self, pkt: ARPPacket) -> bool:
        """
        Cập nhật bảng IP–MAC với gói ARP mới.

        Returns:
            True  nếu phát hiện MAC thay đổi (suspicious)
            False nếu bình thường
        """
        self.total_packets += 1
        ip  = pkt.sender_ip
        mac = pkt.sender_mac
        ts  = pkt.timestamp

        # Bỏ qua các IP/MAC không hợp lệ
        if ip in ("0.0.0.0", "") or mac in ("00:00:00:00:00:00", ""):
            return False

        history = self.table[ip]

        # Lần đầu thấy IP này → thêm vào bảng, không cảnh báo
        if not history:
            history.append((mac, ts))
            return False

        # Lấy MAC gần nhất đã biết
        last_mac, last_ts = history[-1]

        # MAC không thay đổi → bình thường
        if mac == last_mac:
            return False

        # ── PHÁT HIỆN MAC THAY ĐỔI ──
        self.change_count += 1
        history.append((mac, ts))

        # Tạo log entry
        log_entry = {
            "timestamp"   : ts,
            "datetime"    : pkt.datetime_str,
            "event"       : "MAC_CHANGE",
            "ip"          : ip,
            "old_mac"     : last_mac,
            "new_mac"     : mac,
            "time_since_last_change_s": round(ts - last_ts, 3),
            "total_macs_seen": len(set(m for m, _ in history)),
            "label"       : pkt.label  # 0=normal, 1=attack
        }

        # Ghi log ra file JSONL
        self.log_file.write(json.dumps(log_entry) + "\n")
        self.log_file.flush()

        # In cảnh báo ra terminal
        color = "\033[91m" if pkt.label == 1 else "\033[93m"
        reset = "\033[0m"
        print(f"{color}[{'ATTACK' if pkt.label==1 else 'WARN'}] "
              f"MAC THAY ĐỔI: {ip} | "
              f"{last_mac} → {mac} | "
              f"Tổng MAC đã thấy: {log_entry['total_macs_seen']}{reset}")

        return True

    def snapshot(self, current_time: float):
        """
        In trạng thái bảng IP–MAC mỗi 5 giây.
        Chỉ in khi đã qua 5 giây kể từ snapshot trước.
        """
        if current_time - self.last_snapshot_time < 5.0:
            return

        self.last_snapshot_time = current_time
        dt = datetime.fromtimestamp(current_time).strftime("%H:%M:%S")

        print(f"\n{'─'*60}")
        print(f"  📋 IP–MAC TABLE SNAPSHOT [{dt}]")
        print(f"{'─'*60}")
        print(f"  {'IP':<18} {'MAC hiện tại':<20} {'Số MAC đã thấy':<16} {'Trạng thái'}")
        print(f"  {'─'*18} {'─'*20} {'─'*16} {'─'*12}")

        for ip, history in sorted(self.table.items()):
            if not history:
                continue
            current_mac = history[-1][0]
            unique_macs = len(set(m for m, _ in history))
            # Đánh dấu suspicious nếu có >1 MAC
            status = "⚠️  SUSPICIOUS" if unique_macs > 1 else "✅ OK"
            print(f"  {ip:<18} {current_mac:<20} {unique_macs:<16} {status}")

        print(f"{'─'*60}")
        print(f"  Tổng gói đã xử lý: {self.total_packets:,} | "
              f"Thay đổi MAC: {self.change_count}\n")

    def get_mac_history(self, ip: str) -> List[Tuple[str, float]]:
        """Trả về lịch sử MAC của một IP."""
        return self.table.get(ip, [])

    def get_unique_macs(self, ip: str) -> int:
        """Trả về số MAC duy nhất đã thấy cho một IP."""
        history = self.table.get(ip, [])
        return len(set(m for m, _ in history))

    def get_suspicious_ips(self) -> List[str]:
        """Trả về danh sách IP có nhiều hơn 1 MAC."""
        return [ip for ip, hist in self.table.items()
                if len(set(m for m, _ in hist)) > 1]

    def close(self):
        """Đóng file log."""
        self.log_file.close()

    def summary(self):
        """In tổng kết cuối cùng."""
        suspicious = self.get_suspicious_ips()
        print(f"\n{'═'*60}")
        print(f"  TỔNG KẾT BẢNG IP–MAC")
        print(f"{'═'*60}")
        print(f"  Tổng IP đã thấy    : {len(self.table)}")
        print(f"  IP suspicious (>1 MAC): {len(suspicious)}")
        print(f"  Tổng lần đổi MAC   : {self.change_count}")
        print(f"  Log file           : {self.log_path}")

        if suspicious:
            print(f"\n  ⚠️  CÁC IP ĐÁNG NGỜ:")
            for ip in suspicious:
                hist = self.table[ip]
                macs = list(set(m for m, _ in hist))
                print(f"    {ip}: {macs}")
        print(f"{'═'*60}")


# ══════════════════════════════════════════════
# PIPELINE CHÍNH: ĐỌC CSV → CẬP NHẬT BẢNG
# ══════════════════════════════════════════════
def run_pipeline(csv_path: str, log_path: str = "ipmac_changes.jsonl"):
    """
    Chạy toàn bộ pipeline Phần 2:
    1. Parse gói ARP từ CSV
    2. Cập nhật bảng IP–MAC theo thứ tự thời gian
    3. In snapshot mỗi 5 giây (thời gian giả lập)
    4. Xuất thống kê cuối
    """
    print("\n" + "═"*60)
    print("  PHẦN 2 — PHÂN TÍCH GÓI ARP & BẢNG IP–MAC")
    print("═"*60 + "\n")

    # Bước 1: Parse
    packets = parse_arp_from_csv(csv_path)

    # Bước 2: Khởi tạo bảng
    ipmac = IPMACTable(log_path=log_path)

    print(f"\n[INFO] Bắt đầu xử lý {len(packets):,} gói...\n")

    # Bước 3: Xử lý từng gói theo thứ tự thời gian
    for i, pkt in enumerate(packets):
        # Cập nhật bảng IP–MAC
        ipmac.update(pkt)

        # In snapshot mỗi 5 giây (theo timestamp thực của gói)
        ipmac.snapshot(pkt.timestamp)

        # In tiến độ mỗi 1000 gói
        if (i + 1) % 1000 == 0:
            print(f"[PROGRESS] Đã xử lý {i+1:,}/{len(packets):,} gói...")

    # Bước 4: Tổng kết
    ipmac.summary()
    ipmac.close()

    # Bước 5: Xuất bảng IP–MAC ra CSV để dùng cho Phần 3
    export_ipmac_csv(ipmac, "ipmac_table_final.csv")

    return ipmac, packets


def export_ipmac_csv(ipmac: IPMACTable, output_path: str):
    """Xuất bảng IP–MAC cuối cùng ra CSV."""
    rows = []
    for ip, history in ipmac.table.items():
        if not history:
            continue
        unique_macs = list(set(m for m, _ in history))
        rows.append({
            "ip"              : ip,
            "current_mac"     : history[-1][0],
            "first_seen"      : history[0][1],
            "last_seen"       : history[-1][1],
            "total_changes"   : len(history) - 1,
            "unique_mac_count": len(unique_macs),
            "all_macs"        : "|".join(unique_macs),
            "is_suspicious"   : int(len(unique_macs) > 1)
        })

    df = pd.DataFrame(rows).sort_values("unique_mac_count", ascending=False)
    df.to_csv(output_path, index=False)
    print(f"\n[INFO] Đã xuất bảng IP–MAC ra: {output_path}")
    print(df.to_string())


# ══════════════════════════════════════════════
# MAIN
# ══════════════════════════════════════════════
if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Phần 2: Xây dựng bảng IP–MAC động từ dataset ARP"
    )
    parser.add_argument("--csv", type=str, default="arp_dataset_raw.csv",
                        help="File CSV từ Phần 1")
    parser.add_argument("--log", type=str, default="ipmac_changes.jsonl",
                        help="File log JSON cho các lần MAC thay đổi")
    args = parser.parse_args()

    ipmac, packets = run_pipeline(args.csv, args.log)
