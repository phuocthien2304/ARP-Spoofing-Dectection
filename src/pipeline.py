"""
╔══════════════════════════════════════════════════════════════╗
║  PHẦN 4 — XỬ LÝ ĐA LUỒNG (MULTI-THREAD PIPELINE)         ║
║                                                              ║
║  Thread 1: ARP Sniffer     → packet_queue                  ║
║  Thread 2: State Updater   → feature_queue                  ║
║  Thread 3: AI Classifier   → alert + log                   ║
╚══════════════════════════════════════════════════════════════╝

Chế độ chạy:
    1. Live sniff (cần scapy + quyền root/admin):
       python pipeline.py --mode live --iface eth0

    2. Replay từ CSV (không cần root, dùng để test):
       python pipeline.py --mode replay --csv arp_dataset_raw.csv

    3. Replay nhanh từ features CSV (demo AI scoring):
       python pipeline.py --mode demo --csv arp_features.csv
"""

import argparse
import json
import logging
import queue
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime
from typing import List, Dict, Optional, Tuple
import os
import sys

import numpy as np
import pandas as pd

# Màu sắc terminal
RED    = "\033[91m"
YELLOW = "\033[93m"
GREEN  = "\033[92m"
CYAN   = "\033[96m"
RESET  = "\033[0m"
BOLD   = "\033[1m"


# ══════════════════════════════════════════════
# DATACLASS
# ══════════════════════════════════════════════
@dataclass
class ARPPacket:
    """Cấu trúc 1 gói ARP trong pipeline."""
    timestamp         : float
    opcode            : int
    sender_ip         : str
    sender_mac        : str
    target_ip         : str
    target_mac        : str
    packet_size       : int
    inter_arrival_time: float
    is_gratuitous     : int
    label             : int = 0  # ground truth (chỉ có khi replay)


@dataclass
class FeatureWindow:
    """Kết quả feature extraction từ 1 sliding window."""
    timestamp              : float
    F1_mac_change_count    : float
    F2_arp_reply_rate      : float
    F3_unsolicited_reply   : float
    F4_unique_mac_per_ip   : float
    F5_ip_mac_conflict_flag: float
    F6_time_delta_std      : float
    F7_gratuitous_arp_count: float
    F8_packet_rate         : float
    window_label           : int = 0  # ground truth


@dataclass
class AlertEvent:
    """Kết quả phát hiện từ AI Classifier."""
    timestamp      : float
    src_ip         : str
    old_mac        : str
    new_mac        : str
    rule_score     : float   # 0.0 hoặc 1.0
    iso_score      : float   # Isolation Forest anomaly score
    rf_score       : float   # Random Forest probability
    final_verdict  : int     # 0=normal, 1=attack
    latency_ms     : float   # Detection latency
    features       : dict    # F1–F8


# ══════════════════════════════════════════════
# SIMPLE RULE-BASED MODEL (chạy không cần train)
# ══════════════════════════════════════════════
class RuleBasedModel:
    """
    Model rule-based đơn giản dùng để scoring trong pipeline.
    Dùng ngưỡng động theo tải mạng:
        threshold = base × (1 + load_factor)
        load_factor = packet_rate / max_observed_rate
    """
    def __init__(self):
        self.max_observed_rate = 1.0  # Sẽ cập nhật dần

        # Ngưỡng cơ bản (base threshold)
        self.BASE = {
            "mac_change"       : 3,
            "unsolicited"      : 5,
            "unique_mac"       : 2,
            "gratuitous"       : 2,
        }

    def predict(self, fw: FeatureWindow) -> Tuple[int, float]:
        """
        Returns: (prediction, confidence_score)
            prediction: 0=normal, 1=attack
            confidence: 0.0–1.0
        """
        # Cập nhật max observed rate
        self.max_observed_rate = max(self.max_observed_rate, fw.F8_packet_rate)

        # Tính load factor
        load_factor = fw.F8_packet_rate / max(self.max_observed_rate, 1.0)

        # Ngưỡng động
        thresh_mac      = self.BASE["mac_change"]  * (1 + load_factor)
        thresh_unsol    = self.BASE["unsolicited"] * (1 + load_factor)
        thresh_gratuit  = self.BASE["gratuitous"]  * (1 + load_factor)

        # Kiểm tra các rules
        triggered = 0
        total_rules = 4

        if fw.F1_mac_change_count > thresh_mac    : triggered += 1
        if fw.F3_unsolicited_reply > thresh_unsol  : triggered += 1
        if fw.F4_unique_mac_per_ip >= 2            : triggered += 1
        if fw.F7_gratuitous_arp_count > thresh_gratuit: triggered += 1

        # Thêm rule đặc biệt: reply_rate = 1.0 là dấu hiệu rõ ràng
        if fw.F2_arp_reply_rate >= 0.95:
            triggered += 1
            total_rules += 1

        score      = triggered / total_rules
        prediction = 1 if triggered >= 2 else 0
        return prediction, round(score, 3)


# ══════════════════════════════════════════════
# SIMPLE STATISTICAL ANOMALY MODEL
# (thay thế Isolation Forest khi chưa train)
# ══════════════════════════════════════════════
class StatisticalAnomalyModel:
    """
    Model thống kê đơn giản: tính Z-score của từng feature
    so với baseline normal. Nếu Z-score > threshold → anomaly.
    Sẽ được thay thế bởi Isolation Forest thật ở Phần 5.
    """
    def __init__(self):
        # Baseline từ normal traffic (sẽ được cập nhật online)
        self.stats = {
            "F2": {"mean": 0.3,  "std": 0.15},
            "F3": {"mean": 10.0, "std": 8.0},
            "F6": {"mean": 0.08, "std": 0.05},
            "F8": {"mean": 25.0, "std": 15.0},
        }
        self.threshold = 2.5  # Z-score > 2.5 → anomaly

    def predict(self, fw: FeatureWindow) -> Tuple[int, float]:
        values = {
            "F2": fw.F2_arp_reply_rate,
            "F3": fw.F3_unsolicited_reply,
            "F6": fw.F6_time_delta_std,
            "F8": fw.F8_packet_rate,
        }

        z_scores = []
        for key, val in values.items():
            mean = self.stats[key]["mean"]
            std  = max(self.stats[key]["std"], 0.001)
            z    = abs(val - mean) / std
            z_scores.append(z)

        max_z  = max(z_scores) if z_scores else 0
        score  = min(max_z / (self.threshold * 2), 1.0)
        pred   = 1 if max_z > self.threshold else 0
        return pred, round(score, 3)


# ══════════════════════════════════════════════
# SIMPLE RF PROXY (thay thế Random Forest thật)
# ══════════════════════════════════════════════
class SimpleRFProxy:
    """
    Proxy đơn giản cho Random Forest khi chưa train.
    Dùng weighted scoring từ các features quan trọng nhất.
    Sẽ được thay thế bởi RF thật sau khi train ở Phần 5.
    """
    def predict_proba(self, fw: FeatureWindow) -> float:
        """Trả về xác suất là attack (0.0–1.0)."""
        score = 0.0

        # F2: reply rate (trọng số cao nhất)
        score += fw.F2_arp_reply_rate * 0.35

        # F3: unsolicited reply (chuẩn hóa 0-1)
        score += min(fw.F3_unsolicited_reply / 100.0, 1.0) * 0.30

        # F5: conflict flag
        score += fw.F5_ip_mac_conflict_flag * 0.20

        # F1: mac change
        score += min(fw.F1_mac_change_count / 5.0, 1.0) * 0.15

        return round(min(score, 1.0), 3)

    def predict(self, fw: FeatureWindow) -> Tuple[int, float]:
        prob = self.predict_proba(fw)
        return (1 if prob >= 0.5 else 0), prob


# ══════════════════════════════════════════════
# ENSEMBLE VOTING
# ══════════════════════════════════════════════
def ensemble_vote(rule_pred: int, iso_pred: int,
                  rf_pred: int) -> int:
    """
    Majority voting: ≥2/3 model đồng ý → ALERT.
    """
    votes = rule_pred + iso_pred + rf_pred
    return 1 if votes >= 2 else 0


# ══════════════════════════════════════════════
# FEATURE EXTRACTION (inline, cho Thread 2)
# ══════════════════════════════════════════════
def extract_features(window: List[ARPPacket],
                     window_seconds: float = 10.0) -> Optional[FeatureWindow]:
    """Trích xuất 8 features từ sliding window (dùng trong Thread 2)."""
    if len(window) < 2:
        return None

    total    = len(window)
    t_start  = window[0].timestamp
    t_end    = window[-1].timestamp
    duration = max(t_end - t_start, 0.001)

    replies  = [p for p in window if p.opcode == 2]

    # F1: mac_change_count
    local_mac: Dict[str, str] = {}
    mac_changes = 0
    for p in window:
        if p.sender_ip not in ("0.0.0.0", "") and \
           p.sender_mac not in ("00:00:00:00:00:00", ""):
            if p.sender_ip in local_mac and local_mac[p.sender_ip] != p.sender_mac:
                mac_changes += 1
            local_mac[p.sender_ip] = p.sender_mac

    # F2: arp_reply_rate
    reply_rate = len(replies) / total

    # F3: unsolicited_reply_count
    asked = set()
    unsolicited = 0
    for p in window:
        if p.opcode == 1:
            asked.add(p.target_ip)
        elif p.opcode == 2 and p.sender_ip not in asked:
            unsolicited += 1

    # F4: unique_mac_per_ip
    ip_macs: Dict[str, set] = defaultdict(set)
    for p in window:
        if p.sender_ip not in ("0.0.0.0", ""):
            ip_macs[p.sender_ip].add(p.sender_mac)
    avg_unique = float(np.mean([len(v) for v in ip_macs.values()])) \
                 if ip_macs else 1.0

    # F5: ip_mac_conflict_flag
    conflict = int(any(len(v) >= 2 for v in ip_macs.values()))

    # F6: time_delta_std
    ts     = [p.timestamp for p in window]
    deltas = np.diff(ts)
    td_std = float(np.std(deltas)) if len(deltas) > 0 else 0.0

    # F7: gratuitous_arp_count
    gratuitous = sum(p.is_gratuitous for p in window)

    # F8: packet_rate
    pkt_rate = total / duration

    # Label (ground truth, majority vote)
    attack_cnt   = sum(p.label for p in window)
    window_label = 1 if attack_cnt > total * 0.5 else 0

    return FeatureWindow(
        timestamp               = t_end,
        F1_mac_change_count     = mac_changes,
        F2_arp_reply_rate       = round(reply_rate, 4),
        F3_unsolicited_reply    = unsolicited,
        F4_unique_mac_per_ip    = round(avg_unique, 4),
        F5_ip_mac_conflict_flag = conflict,
        F6_time_delta_std       = round(td_std, 6),
        F7_gratuitous_arp_count = gratuitous,
        F8_packet_rate          = round(pkt_rate, 4),
        window_label            = window_label
    )


# ══════════════════════════════════════════════
# PIPELINE CHÍNH
# ══════════════════════════════════════════════
class ARPDetectionPipeline:
    """
    Pipeline 3 thread:
        Thread 1: Sniffer    → packet_queue
        Thread 2: Updater    → feature_queue
        Thread 3: Classifier → alerts + log
    """

    def __init__(self, log_path: str = "arp_detection_log.jsonl",
                 window_seconds: float = 10.0,
                 step_packets: int = 50):

        # Queues giao tiếp giữa threads
        self.packet_queue  = queue.Queue(maxsize=1000)
        self.feature_queue = queue.Queue(maxsize=200)

        # Event để dừng gracefully
        self.stop_event = threading.Event()

        # Config
        self.window_seconds = window_seconds
        self.step_packets   = step_packets
        self.log_path       = log_path

        # Models
        self.rule_model = RuleBasedModel()
        self.iso_model  = StatisticalAnomalyModel()
        self.rf_model   = SimpleRFProxy()

        # Thống kê real-time
        self.stats = {
            "total_packets"  : 0,
            "total_windows"  : 0,
            "total_alerts"   : 0,
            "true_positives" : 0,
            "false_positives": 0,
            "thread_status"  : {
                "sniffer" : "STOPPED",
                "updater" : "STOPPED",
                "classifier": "STOPPED"
            }
        }
        self.stats_lock = threading.Lock()

        # Log file
        self.log_file = open(log_path, "w", encoding="utf-8")

        # Lưu thời điểm gói bất thường đầu tiên (để tính latency)
        self.first_anomaly_time: Optional[float] = None
        self.anomaly_lock = threading.Lock()

        print(f"{CYAN}[PIPELINE] Khởi tạo xong{RESET}")
        print(f"  Window   : {window_seconds}s")
        print(f"  Step     : {step_packets} gói/window")
        print(f"  Log file : {log_path}\n")

    # ─────────────────────────────────────────
    # THREAD 1: ARP SNIFFER
    # ─────────────────────────────────────────
    def thread_sniffer_live(self, iface: str = "eth0"):
        """
        Thread 1 (Live mode): Sniff ARP packets từ network interface.
        Yêu cầu scapy + quyền root/admin.
        """
        try:
            from scapy.all import sniff, ARP, Ether
        except ImportError:
            print(f"{RED}[SNIFFER] Cần cài scapy: pip install scapy{RESET}")
            self.stop_event.set()
            return

        with self.stats_lock:
            self.stats["thread_status"]["sniffer"] = "RUNNING"

        print(f"{GREEN}[SNIFFER] Bắt đầu sniff trên interface: {iface}{RESET}")

        def process_packet(pkt):
            """Callback xử lý từng gói ARP."""
            if self.stop_event.is_set():
                return

            if not pkt.haslayer(ARP):
                return

            arp = pkt[ARP]
            p   = ARPPacket(
                timestamp          = float(pkt.time),
                opcode             = int(arp.op),
                sender_ip          = arp.psrc,
                sender_mac         = arp.hwsrc.lower(),
                target_ip          = arp.pdst,
                target_mac         = arp.hwdst.lower(),
                packet_size        = len(pkt),
                inter_arrival_time = 0.0,
                is_gratuitous      = int(arp.psrc == arp.pdst),
                label              = 0  # Live: không có ground truth
            )

            try:
                self.packet_queue.put_nowait(p)
                with self.stats_lock:
                    self.stats["total_packets"] += 1
            except queue.Full:
                pass  # Drop packet nếu queue đầy

        # Sniff liên tục cho đến khi stop_event được set
        sniff(
            iface  = iface,
            filter = "arp",
            prn    = process_packet,
            store  = False,
            stop_filter = lambda _: self.stop_event.is_set()
        )

        with self.stats_lock:
            self.stats["thread_status"]["sniffer"] = "STOPPED"
        print(f"{YELLOW}[SNIFFER] Dừng.{RESET}")

    def thread_sniffer_replay(self, csv_path: str, speed: float = 0.0):
        """
        Thread 1 (Replay mode): Đọc CSV và đẩy vào queue theo thứ tự thời gian.
        speed=0.0 → replay nhanh nhất có thể (không delay)
        speed=1.0 → replay đúng tốc độ thực tế
        """
        with self.stats_lock:
            self.stats["thread_status"]["sniffer"] = "RUNNING"

        print(f"{GREEN}[SNIFFER] Replay từ: {csv_path} (speed={speed}x){RESET}")

        df = pd.read_csv(csv_path)
        df = df.sort_values("timestamp").reset_index(drop=True)

        prev_ts = None

        for _, row in df.iterrows():
            if self.stop_event.is_set():
                break

            pkt = ARPPacket(
                timestamp          = float(row["timestamp"]),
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

            # Giả lập delay theo thời gian thực (nếu speed > 0)
            if speed > 0 and prev_ts is not None:
                delay = (pkt.timestamp - prev_ts) / speed
                if 0 < delay < 1.0:
                    time.sleep(delay)
            prev_ts = pkt.timestamp

            # Đẩy vào queue (block nếu queue đầy, max 2 giây)
            try:
                self.packet_queue.put(pkt, timeout=2.0)
                with self.stats_lock:
                    self.stats["total_packets"] += 1
            except queue.Full:
                pass

        # Báo hiệu đã đọc xong (đẩy sentinel)
        self.packet_queue.put(None)

        with self.stats_lock:
            self.stats["thread_status"]["sniffer"] = "DONE"
        print(f"{YELLOW}[SNIFFER] Replay xong.{RESET}")

    # ─────────────────────────────────────────
    # THREAD 2: STATE UPDATER
    # ─────────────────────────────────────────
    def thread_state_updater(self):
        """
        Thread 2: Đọc packet_queue, cập nhật IP–MAC table,
        tích lũy sliding window, trích xuất features.
        """
        with self.stats_lock:
            self.stats["thread_status"]["updater"] = "RUNNING"

        print(f"{GREEN}[UPDATER] Bắt đầu.{RESET}")

        # Sliding window (deque tự động xóa gói cũ)
        window: deque = deque()
        pkt_count = 0

        # IP-MAC table: {ip: last_mac}
        ip_mac_table: Dict[str, str] = {}

        while not self.stop_event.is_set():
            try:
                pkt = self.packet_queue.get(timeout=1.0)
            except queue.Empty:
                continue

            # Sentinel → sniffer đã xong
            if pkt is None:
                # Xử lý window cuối còn lại
                if window:
                    fw = extract_features(list(window), self.window_seconds)
                    if fw:
                        self.feature_queue.put(fw)
                self.feature_queue.put(None)  # Báo classifier dừng
                break

            # Cập nhật IP-MAC table — phát hiện MAC thay đổi
            ip  = pkt.sender_ip
            mac = pkt.sender_mac
            if ip not in ("0.0.0.0", "") and \
               mac not in ("00:00:00:00:00:00", ""):
                if ip in ip_mac_table and ip_mac_table[ip] != mac:
                    # Ghi nhận thời điểm bất thường đầu tiên
                    with self.anomaly_lock:
                        if self.first_anomaly_time is None:
                            self.first_anomaly_time = pkt.timestamp
                ip_mac_table[ip] = mac

            # Thêm gói vào sliding window
            window.append(pkt)
            pkt_count += 1

            # Xóa gói cũ hơn window_seconds
            while window and \
                  (pkt.timestamp - window[0].timestamp) > self.window_seconds:
                window.popleft()

            # Trích xuất features mỗi step_packets gói
            if pkt_count % self.step_packets == 0:
                fw = extract_features(list(window), self.window_seconds)
                if fw:
                    try:
                        self.feature_queue.put_nowait(fw)
                        with self.stats_lock:
                            self.stats["total_windows"] += 1
                    except queue.Full:
                        pass

        with self.stats_lock:
            self.stats["thread_status"]["updater"] = "DONE"
        print(f"{YELLOW}[UPDATER] Dừng.{RESET}")

    # ─────────────────────────────────────────
    # THREAD 3: AI CLASSIFIER
    # ─────────────────────────────────────────
    def thread_classifier(self):
        """
        Thread 3: Đọc feature_queue, chạy 3 models,
        ensemble voting, phát alert nếu cần.
        """
        with self.stats_lock:
            self.stats["thread_status"]["classifier"] = "RUNNING"

        print(f"{GREEN}[CLASSIFIER] Bắt đầu.{RESET}")

        while not self.stop_event.is_set():
            try:
                fw = self.feature_queue.get(timeout=1.0)
            except queue.Empty:
                continue

            # Sentinel → updater đã xong
            if fw is None:
                break

            # Lấy thời điểm phân tích
            classify_time = time.time()

            # ── Chạy 3 models ──
            rule_pred, rule_score = self.rule_model.predict(fw)
            iso_pred,  iso_score  = self.iso_model.predict(fw)
            rf_pred,   rf_score   = self.rf_model.predict(fw)

            # ── Ensemble voting ──
            final = ensemble_vote(rule_pred, iso_pred, rf_pred)

            # ── Tính detection latency ──
            with self.anomaly_lock:
                first_t = self.first_anomaly_time
            if first_t and final == 1:
                latency_ms = (classify_time - first_t) * 1000
            else:
                latency_ms = 0.0

            # ── Cập nhật thống kê ──
            with self.stats_lock:
                if final == 1:
                    self.stats["total_alerts"] += 1
                    if fw.window_label == 1:
                        self.stats["true_positives"] += 1
                    else:
                        self.stats["false_positives"] += 1

            # ── In alert nếu phát hiện tấn công ──
            if final == 1:
                self._print_alert(fw, rule_score, iso_score,
                                  rf_score, latency_ms)

            # ── Ghi log JSON ──
            self._write_log(fw, rule_pred, rule_score,
                            iso_pred, iso_score,
                            rf_pred, rf_score,
                            final, latency_ms)

            # ── In status định kỳ ──
            with self.stats_lock:
                total_w = self.stats["total_windows"]
            if total_w % 20 == 0 and total_w > 0:
                self._print_status()

        with self.stats_lock:
            self.stats["thread_status"]["classifier"] = "DONE"
        print(f"{YELLOW}[CLASSIFIER] Dừng.{RESET}")

    # ─────────────────────────────────────────
    # ALERT & LOGGING
    # ─────────────────────────────────────────
    def _print_alert(self, fw: FeatureWindow,
                     rule_score: float, iso_score: float,
                     rf_score: float, latency_ms: float):
        """In cảnh báo đỏ ra terminal."""
        dt = datetime.fromtimestamp(fw.timestamp).strftime("%H:%M:%S")
        print(f"\n{RED}{BOLD}{'!'*60}")
        print(f"  🚨 ARP SPOOFING DETECTED! [{dt}]")
        print(f"{'!'*60}{RESET}")
        print(f"{RED}  Rule-Based  : {rule_score:.3f}  "
              f"{'⚠️ ALERT' if rule_score >= 0.4 else '  OK'}")
        print(f"  Statistical : {iso_score:.3f}  "
              f"{'⚠️ ALERT' if iso_score >= 0.5 else '  OK'}")
        print(f"  RF Proxy    : {rf_score:.3f}  "
              f"{'⚠️ ALERT' if rf_score >= 0.5 else '  OK'}")
        print(f"  ─────────────────────────")
        print(f"  VERDICT     : {RED}🔴 ATTACK{RESET}")
        if latency_ms > 0:
            print(f"{RED}  Latency     : {latency_ms:.1f} ms{RESET}")
        print(f"{RED}  Features:")
        print(f"    F2 reply_rate    = {fw.F2_arp_reply_rate:.3f}")
        print(f"    F3 unsolicited   = {fw.F3_unsolicited_reply}")
        print(f"    F8 packet_rate   = {fw.F8_packet_rate:.1f} pkt/s")
        print(f"{'!'*60}{RESET}\n")

    def _write_log(self, fw: FeatureWindow,
                   rule_pred, rule_score,
                   iso_pred, iso_score,
                   rf_pred, rf_score,
                   final, latency_ms):
        """Ghi log JSON vào file .jsonl."""
        entry = {
            "timestamp"     : fw.timestamp,
            "datetime"      : datetime.fromtimestamp(fw.timestamp).strftime(
                              "%Y-%m-%d %H:%M:%S"),
            "model_scores"  : {
                "rule_based"  : {"pred": rule_pred, "score": rule_score},
                "statistical" : {"pred": iso_pred,  "score": iso_score},
                "rf_proxy"    : {"pred": rf_pred,   "score": rf_score},
            },
            "final_verdict" : final,
            "ground_truth"  : fw.window_label,
            "latency_ms"    : round(latency_ms, 2),
            "features"      : {
                "F1": fw.F1_mac_change_count,
                "F2": fw.F2_arp_reply_rate,
                "F3": fw.F3_unsolicited_reply,
                "F4": fw.F4_unique_mac_per_ip,
                "F5": fw.F5_ip_mac_conflict_flag,
                "F6": fw.F6_time_delta_std,
                "F7": fw.F7_gratuitous_arp_count,
                "F8": fw.F8_packet_rate,
            }
        }
        self.log_file.write(json.dumps(entry) + "\n")
        self.log_file.flush()

    def _print_status(self):
        """In trạng thái pipeline định kỳ."""
        with self.stats_lock:
            s = self.stats.copy()
        print(f"{CYAN}[STATUS] Packets={s['total_packets']:,} | "
              f"Windows={s['total_windows']:,} | "
              f"Alerts={s['total_alerts']} | "
              f"TP={s['true_positives']} | "
              f"FP={s['false_positives']}{RESET}")

    # ─────────────────────────────────────────
    # KHỞI CHẠY PIPELINE
    # ─────────────────────────────────────────
    def run_replay(self, csv_path: str, speed: float = 0.0):
        """Chạy pipeline ở chế độ replay từ CSV."""
        print(f"\n{BOLD}{'═'*60}")
        print(f"  PHẦN 4 — ARP DETECTION PIPELINE (REPLAY MODE)")
        print(f"{'═'*60}{RESET}\n")

        # Tạo và khởi động 3 threads
        t1 = threading.Thread(
            target=self.thread_sniffer_replay,
            args=(csv_path, speed),
            name="Thread-1-Sniffer",
            daemon=True
        )
        t2 = threading.Thread(
            target=self.thread_state_updater,
            name="Thread-2-Updater",
            daemon=True
        )
        t3 = threading.Thread(
            target=self.thread_classifier,
            name="Thread-3-Classifier",
            daemon=True
        )

        print(f"{GREEN}[PIPELINE] Khởi động 3 threads...{RESET}")
        t1.start()
        t2.start()
        t3.start()

        # Chờ tất cả threads hoàn thành
        try:
            t1.join()
            t2.join()
            t3.join()
        except KeyboardInterrupt:
            print(f"\n{YELLOW}[PIPELINE] Nhận Ctrl+C → dừng gracefully...{RESET}")
            self.stop_event.set()
            t1.join(timeout=3)
            t2.join(timeout=3)
            t3.join(timeout=3)

        self._print_final_summary()
        self.log_file.close()

    def run_live(self, iface: str = "eth0"):
        """Chạy pipeline ở chế độ live sniff."""
        print(f"\n{BOLD}{'═'*60}")
        print(f"  PHẦN 4 — ARP DETECTION PIPELINE (LIVE MODE)")
        print(f"  Interface: {iface}")
        print(f"  Nhấn Ctrl+C để dừng")
        print(f"{'═'*60}{RESET}\n")

        t1 = threading.Thread(
            target=self.thread_sniffer_live,
            args=(iface,),
            name="Thread-1-Sniffer",
            daemon=True
        )
        t2 = threading.Thread(
            target=self.thread_state_updater,
            name="Thread-2-Updater",
            daemon=True
        )
        t3 = threading.Thread(
            target=self.thread_classifier,
            name="Thread-3-Classifier",
            daemon=True
        )

        t1.start()
        t2.start()
        t3.start()

        try:
            while not self.stop_event.is_set():
                time.sleep(5)
                self._print_status()
        except KeyboardInterrupt:
            print(f"\n{YELLOW}[PIPELINE] Dừng gracefully...{RESET}")
            self.stop_event.set()

        t1.join(timeout=5)
        t2.join(timeout=5)
        t3.join(timeout=5)
        self._print_final_summary()
        self.log_file.close()

    def _print_final_summary(self):
        """In tổng kết cuối cùng."""
        with self.stats_lock:
            s = self.stats.copy()

        tp = s["true_positives"]
        fp = s["false_positives"]
        alerts = s["total_alerts"]

        precision = tp / max(alerts, 1)
        print(f"\n{BOLD}{'═'*60}")
        print(f"  TỔNG KẾT PIPELINE")
        print(f"{'═'*60}{RESET}")
        print(f"  Tổng gói đã xử lý : {s['total_packets']:,}")
        print(f"  Tổng windows       : {s['total_windows']:,}")
        print(f"  Tổng ALERTS        : {alerts}")
        print(f"  True Positives     : {tp}")
        print(f"  False Positives    : {fp}")
        print(f"  Precision          : {precision:.3f}")
        print(f"  Log file           : {self.log_path}")
        print(f"{'═'*60}\n")


# ══════════════════════════════════════════════
# MAIN
# ══════════════════════════════════════════════
def main():
    parser = argparse.ArgumentParser(
        description="Phần 4: Multi-thread ARP Detection Pipeline"
    )
    parser.add_argument("--mode", choices=["live", "replay"],
                        default="replay",
                        help="live=sniff thật, replay=đọc CSV")
    parser.add_argument("--csv",   type=str, default="arp_dataset_raw.csv",
                        help="File CSV để replay (mode=replay)")
    parser.add_argument("--iface", type=str, default="eth0",
                        help="Network interface (mode=live)")
    parser.add_argument("--speed", type=float, default=0.0,
                        help="Tốc độ replay: 0=nhanh nhất, 1=thực tế")
    parser.add_argument("--window",type=float, default=10.0,
                        help="Sliding window (giây)")
    parser.add_argument("--step",  type=int,   default=50,
                        help="Trích xuất features mỗi N gói")
    parser.add_argument("--log",   type=str,
                        default="arp_detection_log.jsonl",
                        help="File log JSON output")
    args = parser.parse_args()

    pipeline = ARPDetectionPipeline(
        log_path       = args.log,
        window_seconds = args.window,
        step_packets   = args.step
    )

    if args.mode == "replay":
        pipeline.run_replay(args.csv, speed=args.speed)
    else:
        pipeline.run_live(args.iface)


if __name__ == "__main__":
    main()
