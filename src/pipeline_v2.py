"""
╔══════════════════════════════════════════════════════════════╗
║  PHẦN 4 v2 — PIPELINE VỚI MODEL THẬT                       ║
║                                                              ║
║  Thay thế toàn bộ model giả (SimpleRFProxy,                 ║
║  StatisticalAnomalyModel) bằng model thật đã train:         ║
║    - Random Forest    (model_random_forest.pkl)             ║
║    - Isolation Forest (model_isolation_forest.pkl)          ║
║    - Autoencoder      (model_autoencoder.json)              ║
║    - Rule-Based       (rule_config.json + ngưỡng động)      ║
║                                                              ║
║  Thread 1: ARP Sniffer     → packet_queue                   ║
║  Thread 2: State Updater   → feature_queue                  ║
║  Thread 3: AI Classifier   → alert + log                    ║
╚══════════════════════════════════════════════════════════════╝

Cách chạy:
    # Live mode (cần quyền Administrator + scapy)
    python src/pipeline_v2.py --mode live \\
        --iface "VMware Network Adapter VMnet1" \\
        --models models \\
        --log logs/live_v2_log.jsonl \\
        --step 20

    # Replay mode (test không cần root)
    python src/pipeline_v2.py --mode replay \\
        --csv data/arp_dataset_raw.csv \\
        --models models \\
        --log logs/replay_v2_log.jsonl \\
        --step 20
"""

import argparse
import json
import os
import pickle
import joblib
import queue
import sys
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime
from typing import Dict, List, Optional, Tuple

import numpy as np
import pandas as pd

# ──────────────────────────────────────────────
# Màu terminal
# ──────────────────────────────────────────────
RED    = "\033[91m"
YELLOW = "\033[93m"
GREEN  = "\033[92m"
CYAN   = "\033[96m"
RESET  = "\033[0m"
BOLD   = "\033[1m"

# Tên 8 features theo đúng thứ tự train
FEATURE_NAMES = [
    "F1_mac_change_count",
    "F2_arp_reply_rate",
    "F3_unsolicited_reply_count",
    "F4_unique_mac_per_ip",
    "F5_ip_mac_conflict_flag",
    "F6_time_delta_std",
    "F7_gratuitous_arp_count",
    "F8_packet_rate",
]


# ══════════════════════════════════════════════
# DATACLASS
# ══════════════════════════════════════════════
@dataclass
class ARPPacket:
    timestamp          : float
    opcode             : int
    sender_ip          : str
    sender_mac         : str
    target_ip          : str
    target_mac         : str
    packet_size        : int
    inter_arrival_time : float
    is_gratuitous      : int
    label              : int = 0  # ground truth (chỉ có khi replay)


@dataclass
class FeatureWindow:
    timestamp               : float
    F1_mac_change_count     : float
    F2_arp_reply_rate       : float
    F3_unsolicited_reply    : float
    F4_unique_mac_per_ip    : float
    F5_ip_mac_conflict_flag : float
    F6_time_delta_std       : float
    F7_gratuitous_arp_count : float
    F8_packet_rate          : float
    window_label            : int = 0

    def to_array(self) -> np.ndarray:
        """Chuyển 8 features thành numpy array theo đúng thứ tự train."""
        return np.array([[
            self.F1_mac_change_count,
            self.F2_arp_reply_rate,
            self.F3_unsolicited_reply,
            self.F4_unique_mac_per_ip,
            self.F5_ip_mac_conflict_flag,
            self.F6_time_delta_std,
            self.F7_gratuitous_arp_count,
            self.F8_packet_rate,
        ]], dtype=np.float32)

    def to_dict(self) -> dict:
        return {
            "F1": self.F1_mac_change_count,
            "F2": self.F2_arp_reply_rate,
            "F3": self.F3_unsolicited_reply,
            "F4": self.F4_unique_mac_per_ip,
            "F5": self.F5_ip_mac_conflict_flag,
            "F6": self.F6_time_delta_std,
            "F7": self.F7_gratuitous_arp_count,
            "F8": self.F8_packet_rate,
        }


# ══════════════════════════════════════════════
# LOAD MODELS THẬT
# ══════════════════════════════════════════════
class ModelLoader:
    """
    Load toàn bộ models từ thư mục models/:
        scaler.pkl
        model_random_forest.pkl
        model_isolation_forest.pkl
        model_autoencoder.json
        rule_config.json
    """

    def __init__(self, models_dir: str = "models"):
        self.models_dir = models_dir
        self.scaler         = None
        self.rf_model       = None
        self.if_model       = None
        self.ae_data        = None   # raw dict từ model_autoencoder.json
        self.rule_config    = None
        self._load_all()

    def _load_all(self):
        print(f"\n{CYAN}[MODELS] Đang load models từ: {self.models_dir}{RESET}")

        # ── Scaler ──
        scaler_path = os.path.join(self.models_dir, "scaler.pkl")
        if os.path.exists(scaler_path):
            try:
                with open(scaler_path, "rb") as f:
                    self.scaler = pickle.load(f)
                print(f"{GREEN}  [✓] scaler.pkl{RESET}")
            except Exception as e:
                print(f"{YELLOW}  [!] scaler.pkl lỗi ({e}) → dùng raw features{RESET}")
                self.scaler = None
        else:
            print(f"{YELLOW}  [!] scaler.pkl không tìm thấy → dùng raw features{RESET}")

        # ── Random Forest ──
        rf_path = os.path.join(self.models_dir, "model_random_forest.pkl")
        if os.path.exists(rf_path):
            try:
                self.rf_model = joblib.load(rf_path)
                print(f"{GREEN}  [✓] model_random_forest.pkl{RESET}")
            except Exception as e:
                print(f"{RED}  [✗] model_random_forest.pkl lỗi: {e}{RESET}")
                self.rf_model = None
        else:
            print(f"{RED}  [✗] model_random_forest.pkl không tìm thấy{RESET}")

        # ── Isolation Forest ──
        if_path = os.path.join(self.models_dir, "model_isolation_forest.pkl")
        if os.path.exists(if_path):
            try:
                self.if_model = joblib.load(if_path)
                print(f"{GREEN}  [✓] model_isolation_forest.pkl{RESET}")
            except Exception as e:
                print(f"{RED}  [✗] model_isolation_forest.pkl lỗi: {e}{RESET}")
                self.if_model = None
        else:
            print(f"{RED}  [✗] model_isolation_forest.pkl không tìm thấy{RESET}")

        # ── Autoencoder ──
        ae_path = os.path.join(self.models_dir, "model_autoencoder.json")
        if os.path.exists(ae_path):
            try:
                with open(ae_path, "r", encoding="utf-8") as f:
                    self.ae_data = json.load(f)
                threshold = self.ae_data.get("threshold", 0.5)
                n_layers  = len(self.ae_data.get("weights", []))
                print(f"{GREEN}  [✓] model_autoencoder.json "
                      f"(layers={n_layers}, threshold={threshold:.4f}){RESET}")
            except Exception as e:
                print(f"{RED}  [✗] model_autoencoder.json lỗi: {e}{RESET}")
                self.ae_data = None
        else:
            print(f"{RED}  [✗] model_autoencoder.json không tìm thấy{RESET}")
            self.ae_data = None

        # ── Rule config ──
        rule_path = os.path.join(self.models_dir, "rule_config.json")
        if os.path.exists(rule_path):
            with open(rule_path, "r", encoding="utf-8") as f:
                self.rule_config = json.load(f)
            print(f"{GREEN}  [✓] rule_config.json{RESET}")
        else:
            # Dùng config mặc định đã tối ưu
            self.rule_config = {
                "max_observed_rate": 50.0,
                "base_thresholds": {
                    "mac_change" : 1,
                    "unsolicited": 3,
                    "unique_mac" : 2,
                    "gratuitous" : 1,
                    "reply_rate" : 0.70,
                }
            }
            print(f"{YELLOW}  [!] rule_config.json không tìm thấy → dùng mặc định{RESET}")

        print(f"{CYAN}[MODELS] Load xong.{RESET}\n")

    def transform(self, fw: FeatureWindow) -> np.ndarray:
        """Scale features nếu có scaler, không thì trả raw."""
        X = fw.to_array()
        if self.scaler is not None:
            X = self.scaler.transform(X)
        return X

    def all_loaded(self) -> bool:
        return (self.rf_model is not None and
                self.if_model is not None and
                self.ae_data is not None)


# ══════════════════════════════════════════════
# MODEL WRAPPERS
# ══════════════════════════════════════════════

class RealRuleBasedModel:
    """
    Rule-Based dùng rule_config.json (ngưỡng đã tối ưu).
    Ngưỡng động: threshold = base × (1 + load_factor)
    """
    def __init__(self, config: dict):
        self.config = config
        self.max_observed_rate = config.get("max_observed_rate", 50.0)
        self.base = config.get("base_thresholds", {
            "mac_change" : 1,
            "unsolicited": 3,
            "unique_mac" : 2,
            "gratuitous" : 1,
            "reply_rate" : 0.70,
        })

    def predict(self, fw: FeatureWindow) -> Tuple[int, float]:
        """Returns (prediction, score)"""
        # Cập nhật max rate để tính load factor
        self.max_observed_rate = max(self.max_observed_rate,
                                     fw.F8_packet_rate, 1.0)
        load_factor = fw.F8_packet_rate / self.max_observed_rate

        # Ngưỡng động
        t_mac      = self.base["mac_change"]  * (1 + load_factor)
        t_unsol    = self.base["unsolicited"] * (1 + load_factor)
        t_gratuit  = self.base["gratuitous"]  * (1 + load_factor)

        # Kiểm tra từng rule
        triggered   = 0
        total_rules = 5

        if fw.F1_mac_change_count     > t_mac      : triggered += 1
        if fw.F3_unsolicited_reply    > t_unsol     : triggered += 1
        if fw.F4_unique_mac_per_ip    >= self.base["unique_mac"]: triggered += 1
        if fw.F7_gratuitous_arp_count > t_gratuit   : triggered += 1
        if fw.F2_arp_reply_rate       >= self.base["reply_rate"]: triggered += 1

        score      = triggered / total_rules
        prediction = 1 if triggered >= 2 else 0
        return prediction, round(score, 3)


class RealRandomForest:
    """Random Forest thật từ model_random_forest.pkl"""

    def __init__(self, model, loader: ModelLoader):
        self.model  = model
        self.loader = loader

    def predict(self, fw: FeatureWindow) -> Tuple[int, float]:
        X = self.loader.transform(fw)
        pred  = int(self.model.predict(X)[0])
        proba = float(self.model.predict_proba(X)[0][1])  # P(attack)
        return pred, round(proba, 3)


class RealIsolationForest:
    """
    Isolation Forest thật từ model_isolation_forest.pkl.
    IF trả về: -1 = anomaly (attack), +1 = normal
    score_samples: score càng âm → càng anomalous
    """

    def __init__(self, model, loader: ModelLoader):
        self.model  = model
        self.loader = loader

    def predict(self, fw: FeatureWindow) -> Tuple[int, float]:
        X      = self.loader.transform(fw)
        result = int(self.model.predict(X)[0])    # -1 hoặc +1
        # score_samples: khoảng [-0.5, 0], càng âm = càng anomalous
        raw_score = float(self.model.score_samples(X)[0])
        # Chuẩn hóa về [0, 1]: 0 = normal, 1 = anomaly
        norm_score = max(0.0, min(1.0, (-raw_score - 0.0) / 0.5))
        pred = 1 if result == -1 else 0
        return pred, round(norm_score, 3)


class RealAutoencoder:
    """
    Autoencoder NumPy thuần từ model_autoencoder.json.
    Khớp đúng cấu trúc lưu bởi NumpyAutoencoder.save() trong train_models.py:
        {
            "weights"  : [ [layer0_W], [layer1_W], ... ],
            "biases"   : [ [layer0_b], [layer1_b], ... ],
            "threshold": 0.xxxx,
            "dims"     : [8, 16, 8, 4, 8, 16, 8]
        }
    """

    def __init__(self, ae_data: dict, loader: ModelLoader):
        self.loader    = loader
        self.threshold = float(ae_data.get("threshold", 0.5))
        # Convert list of lists -> list of numpy arrays
        self.weights = [np.array(W) for W in ae_data["weights"]]
        self.biases  = [np.array(b) for b in ae_data["biases"]]

    @staticmethod
    def _relu(x: np.ndarray) -> np.ndarray:
        return np.maximum(0, x)

    def _reconstruct(self, X: np.ndarray) -> np.ndarray:
        """
        Forward pass khớp với NumpyAutoencoder._forward():
          - Hidden layers: ReLU
          - Output layer : linear (không activation)
        """
        current = X
        for i, (W, b) in enumerate(zip(self.weights, self.biases)):
            z = current @ W + b
            if i < len(self.weights) - 1:
                current = self._relu(z)   # hidden: ReLU
            else:
                current = z               # output: linear
        return current

    def predict(self, fw: FeatureWindow) -> Tuple[int, float]:
        X     = self.loader.transform(fw)
        recon = self._reconstruct(X)
        error = float(np.mean((X - recon) ** 2))
        pred  = 1 if error >= self.threshold else 0
        norm  = min(error / max(self.threshold * 2, 1e-9), 1.0)
        return pred, round(norm, 3)


# ══════════════════════════════════════════════
# ENSEMBLE VOTING
# ══════════════════════════════════════════════
def ensemble_vote(rule_pred: int, rf_pred: int,
                  if_pred: int, ae_pred: int) -> Tuple[int, int]:
    """
    Majority voting 4 models: ≥2 vote ATTACK → ATTACK.
    Bỏ qua IF nếu IF luôn kém (F1=0) — tùy chọn.

    Returns: (final_prediction, vote_count)
    """
    votes = rule_pred + rf_pred + if_pred + ae_pred
    return (1 if votes >= 3 else 0), votes


# ══════════════════════════════════════════════
# FEATURE EXTRACTION (giữ nguyên từ pipeline.py)
# ══════════════════════════════════════════════
def extract_features(window: List[ARPPacket],
                     window_seconds: float = 10.0) -> Optional[FeatureWindow]:
    """Trích xuất 8 features từ sliding window."""
    if len(window) < 2:
        return None

    total    = len(window)
    t_start  = window[0].timestamp
    t_end    = window[-1].timestamp
    duration = max(t_end - t_start, 0.001)

    replies = [p for p in window if p.opcode == 2]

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
    asked       = set()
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

    # Label (ground truth, majority vote — chỉ có khi replay)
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
        window_label            = window_label,
    )


# ══════════════════════════════════════════════
# PIPELINE CHÍNH
# ══════════════════════════════════════════════
class ARPDetectionPipelineV2:
    """
    Pipeline v2: 3 thread với model THẬT.
        Thread 1: ARP Sniffer     → packet_queue
        Thread 2: State Updater   → feature_queue
        Thread 3: AI Classifier   → alert + log
    """

    def __init__(self,
                 models_dir    : str   = "models",
                 log_path      : str   = "logs/live_v2_log.jsonl",
                 window_seconds: float = 10.0,
                 step_packets  : int   = 20):

        # ── Load models ──
        self.loader = ModelLoader(models_dir)

        # ── Khởi tạo model wrappers ──
        self.rule_model = RealRuleBasedModel(self.loader.rule_config)

        self.rf_model = (
            RealRandomForest(self.loader.rf_model, self.loader)
            if self.loader.rf_model else None
        )
        self.if_model = (
            RealIsolationForest(self.loader.if_model, self.loader)
            if self.loader.if_model else None
        )
        self.ae_model = (
            RealAutoencoder(self.loader.ae_data, self.loader)
            if self.loader.ae_data else None
        )

        if not self.loader.all_loaded():
            print(f"{YELLOW}[WARN] Một số model chưa load được. "
                  f"Pipeline vẫn chạy với model có sẵn.{RESET}\n")

        # ── Queue & threading ──
        self.packet_queue  = queue.Queue(maxsize=1000)
        self.feature_queue = queue.Queue(maxsize=200)
        self.stop_event    = threading.Event()

        # ── Config ──
        self.window_seconds = window_seconds
        self.step_packets   = step_packets
        self.log_path       = log_path

        # ── Đảm bảo thư mục log tồn tại ──
        os.makedirs(os.path.dirname(log_path), exist_ok=True) \
            if os.path.dirname(log_path) else None
        self.log_file = open(log_path, "w", encoding="utf-8")

        # ── Thống kê ──
        self.stats = {
            "total_packets"   : 0,
            "total_windows"   : 0,
            "total_alerts"    : 0,
            "true_positives"  : 0,
            "false_positives" : 0,
        }
        self.stats_lock    = threading.Lock()

        # ── Tính latency: lưu timestamp gói bất thường đầu tiên ──
        self.first_anomaly_time : Optional[float] = None
        self.anomaly_lock       = threading.Lock()

        # ── Window counter (để in status) ──
        self.window_counter = 0

        print(f"{CYAN}[PIPELINE v2] Khởi tạo xong{RESET}")
        print(f"  Window   : {window_seconds}s")
        print(f"  Step     : {step_packets} gói/window")
        print(f"  Log      : {log_path}\n")

    # ──────────────────────────────────────────
    # THREAD 1: SNIFFER (Live)
    # ──────────────────────────────────────────
    def thread_sniffer_live(self, iface: str):
        try:
            from scapy.all import sniff, ARP
        except ImportError:
            print(f"{RED}[SNIFFER] Lỗi: pip install scapy{RESET}")
            self.stop_event.set()
            return

        print(f"{GREEN}[SNIFFER] Sniffing trên: {iface}{RESET}")
        print(f"{GREEN}[SNIFFER] Nhấn Ctrl+C để dừng...{RESET}\n")

        def on_packet(pkt):
            if self.stop_event.is_set():
                return
            if not pkt.haslayer(ARP):
                return
            arp = pkt[ARP]
            p = ARPPacket(
                # QUAN TRỌNG: dùng time.time() thay vì pkt.time
                # để tránh bug latency ~118M ms khi timestamp lệch múi giờ
                timestamp          = time.time(),
                opcode             = int(arp.op),
                sender_ip          = arp.psrc,
                sender_mac         = arp.hwsrc.lower(),
                target_ip          = arp.pdst,
                target_mac         = arp.hwdst.lower(),
                packet_size        = len(pkt),
                inter_arrival_time = 0.0,
                is_gratuitous      = int(arp.psrc == arp.pdst),
                label              = 0,  # Live: không có ground truth
            )
            try:
                self.packet_queue.put_nowait(p)
                with self.stats_lock:
                    self.stats["total_packets"] += 1
            except queue.Full:
                pass

        sniff(
            iface       = iface,
            filter      = "arp",
            prn         = on_packet,
            store       = False,
            stop_filter = lambda _: self.stop_event.is_set(),
        )
        print(f"{YELLOW}[SNIFFER] Dừng.{RESET}")

    # ──────────────────────────────────────────
    # THREAD 1: SNIFFER (Replay)
    # ──────────────────────────────────────────
    def thread_sniffer_replay(self, csv_path: str, speed: float = 0.0):
        print(f"{GREEN}[SNIFFER] Replay từ: {csv_path}{RESET}\n")

        df      = pd.read_csv(csv_path)
        df      = df.sort_values("timestamp").reset_index(drop=True)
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
                label              = int(row["label"]),
            )

            if speed > 0 and prev_ts is not None:
                delay = (pkt.timestamp - prev_ts) / speed
                if 0 < delay < 1.0:
                    time.sleep(delay)
            prev_ts = pkt.timestamp

            try:
                self.packet_queue.put(pkt, timeout=2.0)
                with self.stats_lock:
                    self.stats["total_packets"] += 1
            except queue.Full:
                pass

        self.packet_queue.put(None)  # Sentinel
        print(f"{YELLOW}[SNIFFER] Replay xong.{RESET}")

    # ──────────────────────────────────────────
    # THREAD 2: STATE UPDATER
    # ──────────────────────────────────────────
    def thread_state_updater(self):
        print(f"{GREEN}[UPDATER] Bắt đầu.{RESET}")

        window    : deque = deque()
        pkt_count : int   = 0
        ip_mac_table : Dict[str, str] = {}

        while not self.stop_event.is_set():
            try:
                pkt = self.packet_queue.get(timeout=1.0)
            except queue.Empty:
                continue

            # Sentinel → sniffer xong
            if pkt is None:
                if window:
                    fw = extract_features(list(window), self.window_seconds)
                    if fw:
                        self.feature_queue.put(fw)
                self.feature_queue.put(None)
                break

            # Theo dõi thay đổi MAC để tính latency
            ip  = pkt.sender_ip
            mac = pkt.sender_mac
            if ip not in ("0.0.0.0", "") and \
               mac not in ("00:00:00:00:00:00", ""):
                if ip in ip_mac_table and ip_mac_table[ip] != mac:
                    with self.anomaly_lock:
                        if self.first_anomaly_time is None:
                            self.first_anomaly_time = pkt.timestamp
                ip_mac_table[ip] = mac

            # Sliding window
            window.append(pkt)
            pkt_count += 1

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

        print(f"{YELLOW}[UPDATER] Dừng.{RESET}")

    # ──────────────────────────────────────────
    # THREAD 3: AI CLASSIFIER
    # ──────────────────────────────────────────
    def thread_classifier(self):
        print(f"{GREEN}[CLASSIFIER] Bắt đầu. Models sẵn sàng.{RESET}")

        while not self.stop_event.is_set():
            try:
                fw = self.feature_queue.get(timeout=1.0)
            except queue.Empty:
                continue

            if fw is None:
                break

            classify_time = time.time()

            # ── Rule-Based ──
            rule_pred, rule_score = self.rule_model.predict(fw)

            # ── Random Forest ──
            if self.rf_model:
                rf_pred, rf_score = self.rf_model.predict(fw)
            else:
                rf_pred, rf_score = 0, 0.0

            # ── Isolation Forest ──
            if self.if_model:
                if_pred, if_score = self.if_model.predict(fw)
            else:
                if_pred, if_score = 0, 0.0

            # ── Autoencoder ──
            if self.ae_model:
                ae_pred, ae_score = self.ae_model.predict(fw)
            else:
                ae_pred, ae_score = 0, 0.0

            # ── Ensemble voting (4 models, ≥2 → ATTACK) ──
            final, vote_count = ensemble_vote(rule_pred, rf_pred,
                                              if_pred, ae_pred)

            # ── Latency (chỉ tính khi phát hiện attack) ──
            with self.anomaly_lock:
                first_t = self.first_anomaly_time
            if first_t and final == 1:
                latency_ms = (classify_time - first_t) * 1000
            else:
                latency_ms = 0.0

            # ── Thống kê ──
            with self.stats_lock:
                if final == 1:
                    self.stats["total_alerts"] += 1
                    if fw.window_label == 1:
                        self.stats["true_positives"] += 1
                    else:
                        self.stats["false_positives"] += 1

            # ── In mỗi window (mode verbose) hoặc chỉ khi alert ──
            self.window_counter += 1
            self._print_window_result(
                fw, rule_pred, rule_score,
                rf_pred, rf_score,
                if_pred, if_score,
                ae_pred, ae_score,
                final, vote_count, latency_ms
            )

            # ── Ghi log ──
            self._write_log(
                fw, rule_pred, rule_score,
                rf_pred, rf_score,
                if_pred, if_score,
                ae_pred, ae_score,
                final, vote_count, latency_ms
            )

            # ── In status tổng mỗi 10 windows ──
            if self.window_counter % 10 == 0:
                self._print_status()

        print(f"{YELLOW}[CLASSIFIER] Dừng.{RESET}")

    # ──────────────────────────────────────────
    # IN KẾT QUẢ TỪNG WINDOW
    # ──────────────────────────────────────────
    def _print_window_result(self,
                              fw          : FeatureWindow,
                              rule_pred   : int,   rule_score : float,
                              rf_pred     : int,   rf_score   : float,
                              if_pred     : int,   if_score   : float,
                              ae_pred     : int,   ae_score   : float,
                              final       : int,
                              vote_count  : int,
                              latency_ms  : float):
        dt = datetime.fromtimestamp(fw.timestamp).strftime("%H:%M:%S")

        if final == 1:
            # ── ALERT: in đỏ nổi bật ──
            print(f"\n{RED}{BOLD}{'!'*60}")
            print(f"  🚨 ARP SPOOFING DETECTED! [{dt}]")
            print(f"{'!'*60}{RESET}")
            print(f"{RED}  Rule-Based  : {'ATTACK ⚠' if rule_pred else 'normal ':8}  "
                  f"score={rule_score:.3f}")
            print(f"  RandomForest: {'ATTACK ⚠' if rf_pred   else 'normal ':8}  "
                  f"score={rf_score:.3f}")
            print(f"  Isol.Forest : {'ATTACK ⚠' if if_pred   else 'normal ':8}  "
                  f"score={if_score:.3f}")
            print(f"  Autoencoder : {'ATTACK ⚠' if ae_pred   else 'normal ':8}  "
                  f"score={ae_score:.3f}")
            print(f"  {'─'*40}")
            print(f"  ENSEMBLE    : 🔴 ATTACK  ({vote_count}/4 votes)")
            if latency_ms > 0:
                print(f"  Latency     : {latency_ms:.1f} ms")
            print(f"  Features    : "
                  f"F2={fw.F2_arp_reply_rate:.2f} "
                  f"F3={fw.F3_unsolicited_reply} "
                  f"F8={fw.F8_packet_rate:.1f}pkt/s")
            print(f"{'!'*60}{RESET}\n")
        else:
            # ── Normal: in xanh ngắn gọn ──
            print(f"{GREEN}[W{self.window_counter:04d}] [{dt}] NORMAL  "
                  f"Rule={rule_score:.2f} RF={rf_score:.2f} "
                  f"IF={if_score:.2f} AE={ae_score:.2f} "
                  f"| F2={fw.F2_arp_reply_rate:.2f} "
                  f"F8={fw.F8_packet_rate:.1f}pkt/s{RESET}")

    # ──────────────────────────────────────────
    # WRITE LOG JSONL
    # ──────────────────────────────────────────
    def _write_log(self,
                   fw          : FeatureWindow,
                   rule_pred   : int,  rule_score : float,
                   rf_pred     : int,  rf_score   : float,
                   if_pred     : int,  if_score   : float,
                   ae_pred     : int,  ae_score   : float,
                   final       : int,
                   vote_count  : int,
                   latency_ms  : float):
        entry = {
            "timestamp"    : fw.timestamp,
            "datetime"     : datetime.fromtimestamp(fw.timestamp)
                             .strftime("%Y-%m-%d %H:%M:%S"),
            "model_scores" : {
                "rule_based"      : {"pred": rule_pred, "score": rule_score},
                "random_forest"   : {"pred": rf_pred,   "score": rf_score},
                "isolation_forest": {"pred": if_pred,   "score": if_score},
                "autoencoder"     : {"pred": ae_pred,   "score": ae_score},
            },
            "ensemble"     : {
                "prediction": final,
                "votes"     : vote_count,
                "verdict"   : "ATTACK" if final == 1 else "NORMAL",
            },
            "ground_truth" : fw.window_label,
            "latency_ms"   : round(latency_ms, 2),
            "features"     : fw.to_dict(),
        }
        self.log_file.write(json.dumps(entry) + "\n")
        self.log_file.flush()

    # ──────────────────────────────────────────
    # STATUS & SUMMARY
    # ──────────────────────────────────────────
    def _print_status(self):
        with self.stats_lock:
            s = self.stats.copy()
        precision = s["true_positives"] / max(s["total_alerts"], 1)
        print(f"{CYAN}[STATUS] Pkts={s['total_packets']:,} | "
              f"Windows={s['total_windows']:,} | "
              f"Alerts={s['total_alerts']} | "
              f"TP={s['true_positives']} FP={s['false_positives']} | "
              f"Precision={precision:.3f}{RESET}")

    def _print_final_summary(self):
        with self.stats_lock:
            s = self.stats.copy()
        tp        = s["true_positives"]
        fp        = s["false_positives"]
        alerts    = s["total_alerts"]
        precision = tp / max(alerts, 1)

        print(f"\n{BOLD}{'═'*60}")
        print(f"  TỔNG KẾT PIPELINE v2")
        print(f"{'═'*60}{RESET}")
        print(f"  Tổng gói đã xử lý  : {s['total_packets']:,}")
        print(f"  Tổng windows       : {s['total_windows']:,}")
        print(f"  Tổng ALERTS        : {alerts}")
        print(f"  True Positives     : {tp}")
        print(f"  False Positives    : {fp}")
        print(f"  Precision          : {precision:.3f}")
        print(f"  Log file           : {self.log_path}")
        print(f"{'═'*60}\n")

    # ──────────────────────────────────────────
    # CHẠY PIPELINE
    # ──────────────────────────────────────────
    def _start_threads(self, t1_target, t1_args):
        """Khởi động 3 threads dùng chung."""
        t1 = threading.Thread(target=t1_target, args=t1_args,
                              name="Thread-1-Sniffer",   daemon=True)
        t2 = threading.Thread(target=self.thread_state_updater,
                              name="Thread-2-Updater",   daemon=True)
        t3 = threading.Thread(target=self.thread_classifier,
                              name="Thread-3-Classifier", daemon=True)
        return t1, t2, t3

    def run_live(self, iface: str = "VMware Network Adapter VMnet1"):
        print(f"\n{BOLD}{'═'*60}")
        print(f"  PIPELINE v2 — LIVE MODE")
        print(f"  Interface : {iface}")
        print(f"  Nhấn Ctrl+C để dừng")
        print(f"{'═'*60}{RESET}\n")

        t1, t2, t3 = self._start_threads(
            self.thread_sniffer_live, (iface,)
        )
        t1.start(); t2.start(); t3.start()

        try:
            while not self.stop_event.is_set():
                time.sleep(1)
        except KeyboardInterrupt:
            print(f"\n{YELLOW}[PIPELINE] Ctrl+C → dừng gracefully...{RESET}")
            self.stop_event.set()

        t1.join(timeout=5)
        t2.join(timeout=5)
        t3.join(timeout=5)
        self._print_final_summary()
        self.log_file.close()

    def run_replay(self, csv_path: str, speed: float = 0.0):
        print(f"\n{BOLD}{'═'*60}")
        print(f"  PIPELINE v2 — REPLAY MODE")
        print(f"  CSV  : {csv_path}")
        print(f"  Speed: {'max' if speed == 0 else f'{speed}x'}")
        print(f"{'═'*60}{RESET}\n")

        t1, t2, t3 = self._start_threads(
            self.thread_sniffer_replay, (csv_path, speed)
        )
        t1.start(); t2.start(); t3.start()

        try:
            t1.join(); t2.join(); t3.join()
        except KeyboardInterrupt:
            print(f"\n{YELLOW}[PIPELINE] Dừng...{RESET}")
            self.stop_event.set()
            t1.join(timeout=3); t2.join(timeout=3); t3.join(timeout=3)

        self._print_final_summary()
        self.log_file.close()


# ══════════════════════════════════════════════
# MAIN
# ══════════════════════════════════════════════
def main():
    parser = argparse.ArgumentParser(
        description="Pipeline v2 — ARP Spoofing Detection với model thật"
    )
    parser.add_argument("--mode",   choices=["live", "replay"],
                        default="live",
                        help="live=sniff thật | replay=đọc CSV")
    parser.add_argument("--iface",  type=str,
                        default="VMware Network Adapter VMnet1",
                        help="Network interface (mode=live)")
    parser.add_argument("--csv",    type=str,
                        default="data/arp_dataset_raw.csv",
                        help="File CSV để replay (mode=replay)")
    parser.add_argument("--models", type=str,
                        default="models",
                        help="Thư mục chứa model files")
    parser.add_argument("--log",    type=str,
                        default="logs/live_v2_log.jsonl",
                        help="File log JSON output")
    parser.add_argument("--window", type=float, default=10.0,
                        help="Sliding window (giây), mặc định: 10")
    parser.add_argument("--step",   type=int,   default=20,
                        help="Trích xuất features mỗi N gói, mặc định: 20")
    parser.add_argument("--speed",  type=float, default=0.0,
                        help="Tốc độ replay: 0=nhanh nhất, 1=thực tế")
    args = parser.parse_args()

    pipeline = ARPDetectionPipelineV2(
        models_dir     = args.models,
        log_path       = args.log,
        window_seconds = args.window,
        step_packets   = args.step,
    )

    if args.mode == "live":
        pipeline.run_live(iface=args.iface)
    else:
        pipeline.run_replay(csv_path=args.csv, speed=args.speed)


if __name__ == "__main__":
    main()


