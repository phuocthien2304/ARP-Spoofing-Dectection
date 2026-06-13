"""
╔══════════════════════════════════════════════════════════════╗
║  PHẦN 7.1 — LOGGING & ALERT SYSTEM                         ║
║  - Ghi log JSON (arp_detection_log.jsonl)                   ║
║  - Real-time Alert terminal màu đỏ                         ║
║  - Tùy chọn gửi webhook/email                              ║
╚══════════════════════════════════════════════════════════════╝
"""

import json
import os
import smtplib
import time
import threading
from datetime import datetime
from typing import Optional
from collections import deque

# Màu terminal
RED    = "\033[91m"
YELLOW = "\033[93m"
GREEN  = "\033[92m"
CYAN   = "\033[96m"
BOLD   = "\033[1m"
RESET  = "\033[0m"

LOG_FILE = "arp_detection_log.jsonl"


# ══════════════════════════════════════════════
# 7.1 JSON LOGGER
# ══════════════════════════════════════════════
class ARPLogger:
    """
    Ghi log JSON dạng JSONL (JSON Lines).
    Mỗi event = 1 dòng JSON độc lập.
    Format: { timestamp, datetime, src_ip, old_mac, new_mac,
              model_scores, final_verdict, latency_ms, features }
    """

    def __init__(self, log_path: str = LOG_FILE):
        self.log_path = log_path
        self._lock    = threading.Lock()
        self._file    = open(log_path, "a", encoding="utf-8")
        self._count   = 0
        print(f"{CYAN}[LOGGER] Ghi log vào: {log_path}{RESET}")

    def log(self,
            timestamp    : float,
            src_ip       : str,
            old_mac      : str,
            new_mac      : str,
            rule_pred    : int,   rule_score : float,
            iso_pred     : int,   iso_score  : float,
            rf_pred      : int,   rf_score   : float,
            final_verdict: int,
            latency_ms   : float,
            features     : dict,
            ground_truth : int = -1):
        """
        Ghi 1 event vào log file.
        ground_truth=-1 nghĩa là live mode (không có label thật).
        """
        entry = {
            "timestamp"    : round(timestamp, 3),
            "datetime"     : datetime.fromtimestamp(timestamp).strftime(
                             "%Y-%m-%d %H:%M:%S"),
            "src_ip"       : src_ip,
            "old_mac"      : old_mac,
            "new_mac"      : new_mac,
            "model_scores" : {
                "rule_based" : {"pred": rule_pred,  "score": round(rule_score, 4)},
                "statistical": {"pred": iso_pred,   "score": round(iso_score,  4)},
                "rf_proxy"   : {"pred": rf_pred,    "score": round(rf_score,   4)},
            },
            "final_verdict": final_verdict,
            "ground_truth" : ground_truth,
            "latency_ms"   : round(latency_ms, 2),
            "features"     : {k: round(float(v), 4)
                              for k, v in features.items()},
        }

        with self._lock:
            self._file.write(json.dumps(entry) + "\n")
            self._file.flush()
            self._count += 1

        return entry

    def get_count(self) -> int:
        return self._count

    def close(self):
        with self._lock:
            self._file.close()
        print(f"{CYAN}[LOGGER] Đã ghi {self._count} records.{RESET}")


# ══════════════════════════════════════════════
# 7.2 REAL-TIME ALERT SYSTEM
# ══════════════════════════════════════════════
class AlertSystem:
    """
    Hệ thống alert real-time:
    - In màu đỏ ra terminal
    - Ghi âm thanh beep (Windows)
    - Lưu lịch sử alert trong bộ nhớ
    - Tùy chọn: webhook / email
    """

    def __init__(self,
                 alert_cooldown_s : float = 5.0,
                 max_history      : int   = 100,
                 webhook_url       : Optional[str] = None,
                 email_config      : Optional[dict] = None):
        """
        alert_cooldown_s: Không gửi alert trùng trong N giây
        max_history     : Số alert lưu trong bộ nhớ
        webhook_url     : URL để gửi POST request (Slack/Discord/etc)
        email_config    : {'smtp', 'port', 'user', 'pass', 'to'}
        """
        self.cooldown      = alert_cooldown_s
        self.webhook_url   = webhook_url
        self.email_config  = email_config
        self._history      = deque(maxlen=max_history)
        self._last_alert_t = 0.0
        self._lock         = threading.Lock()
        self._total_alerts = 0

        print(f"{CYAN}[ALERT] AlertSystem khởi tạo "
              f"(cooldown={alert_cooldown_s}s){RESET}")

    def trigger(self,
                timestamp    : float,
                src_ip       : str,
                rule_score   : float,
                iso_score    : float,
                rf_score     : float,
                features     : dict,
                latency_ms   : float = 0.0):
        """
        Kích hoạt alert khi phát hiện tấn công.
        Có cooldown để tránh spam.
        """
        now = time.time()

        with self._lock:
            # Kiểm tra cooldown
            if now - self._last_alert_t < self.cooldown:
                return  # Bỏ qua nếu còn trong cooldown
            self._last_alert_t = now
            self._total_alerts += 1

            alert_info = {
                "timestamp"  : timestamp,
                "datetime"   : datetime.fromtimestamp(timestamp).strftime(
                               "%Y-%m-%d %H:%M:%S"),
                "src_ip"     : src_ip,
                "rule_score" : rule_score,
                "iso_score"  : iso_score,
                "rf_score"   : rf_score,
                "features"   : features,
                "latency_ms" : latency_ms,
                "alert_id"   : self._total_alerts,
            }
            self._history.append(alert_info)

        # In terminal alert (đỏ đậm)
        self._print_terminal_alert(alert_info)

        # Gửi webhook (nếu có cấu hình)
        if self.webhook_url:
            threading.Thread(
                target=self._send_webhook,
                args=(alert_info,),
                daemon=True
            ).start()

        # Gửi email (nếu có cấu hình)
        if self.email_config:
            threading.Thread(
                target=self._send_email,
                args=(alert_info,),
                daemon=True
            ).start()

    def _print_terminal_alert(self, info: dict):
        """In cảnh báo màu đỏ ra terminal."""
        dt    = info["datetime"]
        aid   = info["alert_id"]
        feats = info["features"]

        print(f"\n{RED}{BOLD}")
        print(f"╔{'═'*58}╗")
        print(f"║  🚨 ARP SPOOFING ALERT #{aid:03d} [{dt}]"
              f"{' '*max(0, 17-len(dt))}║")
        print(f"╠{'═'*58}╣")
        print(f"║  Source IP   : {info['src_ip']:<42}║")
        print(f"║  Rule-Based  : {info['rule_score']:.3f}"
              f"  {'⚠️ ALERT' if info['rule_score']>=0.4 else '  OK   '}"
              f"{' '*30}║")
        print(f"║  Statistical : {info['iso_score']:.3f}"
              f"  {'⚠️ ALERT' if info['iso_score']>=0.5  else '  OK   '}"
              f"{' '*30}║")
        print(f"║  RF Model    : {info['rf_score']:.3f}"
              f"  {'⚠️ ALERT' if info['rf_score']>=0.5   else '  OK   '}"
              f"{' '*30}║")
        print(f"╠{'═'*58}╣")
        print(f"║  F2 reply_rate  = {feats.get('F2', 0):.3f}"
              f"  (>0.95 = attack){' '*17}║")
        print(f"║  F3 unsolicited = {feats.get('F3', 0):<5}"
              f"  (>5 = attack)   {' '*17}║")
        print(f"║  F8 pkt_rate    = {feats.get('F8', 0):<7.1f}"
              f"  pkt/s          {' '*17}║")
        print(f"╠{'═'*58}╣")
        print(f"║  🕐 Detection Latency: {info['latency_ms']:.1f} ms"
              f"{' '*max(0, 35-len(str(round(info['latency_ms'],1))))  }║")
        print(f"║  📋 Verdict: ATTACK — Kiểm tra ngay!       "
              f"      ║")
        print(f"╚{'═'*58}╝")
        print(f"{RESET}")

    def _send_webhook(self, info: dict):
        """Gửi alert qua webhook (Slack/Discord/Teams)."""
        try:
            import urllib.request
            payload = json.dumps({
                "text": (
                    f"🚨 *ARP SPOOFING DETECTED*\n"
                    f"Time: {info['datetime']}\n"
                    f"IP: {info['src_ip']}\n"
                    f"F2 reply_rate={info['features'].get('F2',0):.3f}\n"
                    f"F3 unsolicited={info['features'].get('F3',0)}\n"
                    f"Latency: {info['latency_ms']:.1f}ms"
                )
            }).encode("utf-8")

            req = urllib.request.Request(
                self.webhook_url,
                data=payload,
                headers={"Content-Type": "application/json"}
            )
            urllib.request.urlopen(req, timeout=5)
            print(f"{GREEN}[ALERT] Đã gửi webhook.{RESET}")
        except Exception as e:
            print(f"{YELLOW}[ALERT] Lỗi webhook: {e}{RESET}")

    def _send_email(self, info: dict):
        """Gửi email alert."""
        try:
            cfg = self.email_config
            subject = f"[ALERT] ARP Spoofing Detected - {info['datetime']}"
            body = (
                f"ARP Spoofing Alert\n"
                f"{'='*40}\n"
                f"Time      : {info['datetime']}\n"
                f"Source IP : {info['src_ip']}\n"
                f"Rule Score: {info['rule_score']:.3f}\n"
                f"ML Score  : {info['iso_score']:.3f}\n"
                f"RF Score  : {info['rf_score']:.3f}\n"
                f"Latency   : {info['latency_ms']:.1f} ms\n"
                f"\nFeatures:\n"
                + "\n".join(f"  {k}={v:.4f}"
                             for k, v in info["features"].items())
            )
            msg = f"Subject: {subject}\n\n{body}"

            with smtplib.SMTP(cfg["smtp"], cfg["port"]) as server:
                server.starttls()
                server.login(cfg["user"], cfg["pass"])
                server.sendmail(cfg["user"], cfg["to"], msg)
            print(f"{GREEN}[ALERT] Đã gửi email tới {cfg['to']}.{RESET}")
        except Exception as e:
            print(f"{YELLOW}[ALERT] Lỗi email: {e}{RESET}")

    def get_history(self) -> list:
        """Trả về lịch sử alerts."""
        with self._lock:
            return list(self._history)

    def get_stats(self) -> dict:
        """Thống kê alerts."""
        with self._lock:
            return {
                "total_alerts": self._total_alerts,
                "history_size": len(self._history),
            }

    def print_summary(self):
        """In tổng kết alerts."""
        stats = self.get_stats()
        print(f"\n{CYAN}{'═'*50}")
        print(f"  ALERT SYSTEM SUMMARY")
        print(f"{'═'*50}{RESET}")
        print(f"  Tổng alerts đã gửi : {stats['total_alerts']}")
        print(f"  Trong lịch sử      : {stats['history_size']}")
        print(f"{'═'*50}")


# ══════════════════════════════════════════════
# DEMO: Test Alert System
# ══════════════════════════════════════════════
if __name__ == "__main__":
    print(f"\n{BOLD}Testing Alert System...{RESET}\n")

    # Khởi tạo logger
    logger = ARPLogger(log_path="test_alert_log.jsonl")

    # Khởi tạo alert system
    alert = AlertSystem(
        alert_cooldown_s = 1.0,
        max_history      = 50,
        webhook_url      = None,  # Thêm URL Slack/Discord nếu có
        email_config     = None,  # Thêm config email nếu cần
    )

    # Giả lập phát hiện tấn công
    print(f"{YELLOW}[DEMO] Giả lập phát hiện ARP Spoofing...{RESET}")

    features_attack = {
        "F1": 0, "F2": 1.0, "F3": 78,
        "F4": 1.0, "F5": 0,
        "F6": 0.005, "F7": 0, "F8": 7.8
    }

    # Trigger alert
    alert.trigger(
        timestamp   = time.time(),
        src_ip      = "192.168.1.1",
        rule_score  = 0.8,
        iso_score   = 0.95,
        rf_score    = 0.75,
        features    = features_attack,
        latency_ms  = 245.3
    )

    # Log event
    logger.log(
        timestamp     = time.time(),
        src_ip        = "192.168.1.1",
        old_mac       = "aa:bb:cc:dd:ee:ff",
        new_mac       = "00:0c:29:37:db:ea",
        rule_pred     = 1, rule_score  = 0.8,
        iso_pred      = 1, iso_score   = 0.95,
        rf_pred       = 1, rf_score    = 0.75,
        final_verdict = 1,
        latency_ms    = 245.3,
        features      = features_attack,
        ground_truth  = 1
    )

    alert.print_summary()
    logger.close()
    print(f"\n{GREEN}✅ Test hoàn thành!{RESET}")
