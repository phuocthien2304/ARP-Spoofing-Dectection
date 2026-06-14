"""
╔══════════════════════════════════════════════════════════════╗
║  DASHBOARD LIVE — ALL-IN-ONE (pipeline + dashboard)         ║
║                                                              ║
║  Chỉ cần 1 lệnh:                                            ║
║    streamlit run src/dashboard_live.py                       ║
║                                                              ║
║  Tính năng:                                                  ║
║  - Tự khởi động pipeline (3 threads) trong nền              ║
║  - Chọn network interface từ dropdown                        ║
║  - Chỉnh ngưỡng Rule-Based → hot-reload ngay               ║
║  - Bật/tắt Rule-Based, chọn detector                        ║
║  - Xem IP-MAC table, model scores, alert log                 ║
╚══════════════════════════════════════════════════════════════╝
"""

import json
import os
import sys
import time
import threading
from datetime import datetime, timedelta
from pathlib import Path

import pandas as pd
import streamlit as st
import plotly.graph_objects as go
from plotly.subplots import make_subplots

# ── Đường dẫn ──
SRC_DIR     = Path(__file__).parent
BASE        = SRC_DIR.parent
IPMAC_FILE  = BASE / "logs" / "ipmac_state.json"
LOG_FILE    = BASE / "logs" / "live_v2_log.jsonl"
CONFIG_FILE = BASE / "models" / "rule_config.json"

# Thêm src vào path để import pipeline
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

# ══════════════════════════════════════════════
# CẤU HÌNH TRANG
# ══════════════════════════════════════════════
st.set_page_config(
    page_title="ARP Live",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown("""
<style>
.main-header {
    background: linear-gradient(135deg,#1a1a2e,#16213e,#0f3460);
    padding:16px 26px; border-radius:12px; margin-bottom:16px; text-align:center;
}
.main-header h1 { color:#e94560; font-size:2em; margin:0; font-weight:800; }
.main-header p  { color:#a8b2d8; margin:4px 0 0 0; }

.badge-running { background:#2ecc71; color:#fff; padding:3px 10px;
                 border-radius:20px; font-size:.8em; font-weight:bold; }
.badge-stopped { background:#e74c3c; color:#fff; padding:3px 10px;
                 border-radius:20px; font-size:.8em; font-weight:bold; }
.badge-waiting { background:#f39c12; color:#fff; padding:3px 10px;
                 border-radius:20px; font-size:.8em; font-weight:bold; }

.alert-box {
    background:#fff5f5; border:2px solid #e74c3c; border-radius:10px;
    padding:14px 18px; margin:6px 0; animation:pulse 2s infinite;
}
.alert-box h4 { color:#e74c3c; margin:0 0 6px 0; }
.alert-box p  { color:#555; margin:2px 0; font-size:.88em; }
.normal-box {
    background:#f0fff4; border:2px solid #2ecc71; border-radius:10px;
    padding:14px 18px; margin:6px 0;
}
.normal-box h4 { color:#27ae60; margin:0; }

@keyframes pulse {
    0%   { box-shadow:0 0 0 0 rgba(231,76,60,.4); }
    70%  { box-shadow:0 0 0 8px rgba(231,76,60,0); }
    100% { box-shadow:0 0 0 0 rgba(231,76,60,0); }
}
</style>
""", unsafe_allow_html=True)


# ══════════════════════════════════════════════
# LẤY DANH SÁCH NETWORK INTERFACES
# ══════════════════════════════════════════════
@st.cache_data(ttl=60)
def get_interfaces():
    """Lấy danh sách interface từ Scapy, lọc bỏ adapter ảo/VPN."""
    # Từ khóa cần loại bỏ
    EXCLUDE = [
        "tap", "nordvpn", "nordlynx", "openvpn", "loopback",
        "software loopback", "bluetooth", "isatap", "teredo",
        "6to4", "virtual", "vmware", "pseudo",
    ]
    PRIORITY = ["wi-fi", "wireless", "ethernet", "wlan", "local area"]

    try:
        from scapy.arch.windows import get_windows_if_list
        ifaces = get_windows_if_list()

        kept = []
        for iface in ifaces:
            name = iface.get("name", "")
            desc = iface.get("description", "").strip()
            desc_lower = desc.lower()

            # Loại bỏ adapter ảo/VPN
            if any(kw in desc_lower for kw in EXCLUDE):
                continue

            # Tạo label ngắn gọn
            label = desc if desc else name
            kept.append((label, name, desc_lower))

        # Sắp xếp: WiFi/Ethernet lên trên
        def _priority(item):
            d = item[2]
            for i, kw in enumerate(PRIORITY):
                if kw in d:
                    return i
            return len(PRIORITY)

        kept.sort(key=_priority)
        result = [(label, name) for label, name, _ in kept]

        if not result:
            # Fallback: hiện tất cả nếu lọc quá nhiều
            result = [(iface.get("description","") or iface.get("name",""), iface.get("name",""))
                      for iface in ifaces]

        return result if result else [
            ("Wi-Fi (\\Device\\NPF_{C29AACAD-480D-4AF5-BED9-68458143048C})",
             "\\Device\\NPF_{C29AACAD-480D-4AF5-BED9-68458143048C}")
        ]
    except Exception:
        return [("\\Device\\NPF_{C29AACAD-480D-4AF5-BED9-68458143048C}",
                 "\\Device\\NPF_{C29AACAD-480D-4AF5-BED9-68458143048C}")]


# ══════════════════════════════════════════════
# PIPELINE MANAGER (singleton qua session_state)
# ══════════════════════════════════════════════
class PipelineManager:
    """Wrap ARPDetectionPipelineV2 để chạy trong background thread."""

    def __init__(self):
        self.pipeline   = None
        self.thread     = None
        self.running    = False
        self.error      = None
        self.started_at = None
        self.iface      = ""

    def start(self, iface: str, disable_rule: bool, detector: str):
        if self.running:
            return
        self.error   = None
        self.iface   = iface
        os.makedirs(BASE / "logs", exist_ok=True)

        def _run():
            try:
                # Import pipeline (lazy để tránh import loop)
                from pipeline_v2 import ARPDetectionPipelineV2
                self.pipeline = ARPDetectionPipelineV2(
                    models_dir     = str(BASE / "models"),
                    log_path       = str(LOG_FILE),
                    window_seconds = 10.0,
                    step_packets   = 20,
                    disable_rule   = disable_rule,
                    detector       = detector,
                )
                self.running    = True
                self.started_at = datetime.now()
                self.pipeline.run_live(iface=iface, duration=0)
            except Exception as e:
                self.error   = str(e)
                self.running = False

        self.thread = threading.Thread(target=_run, name="PipelineThread", daemon=True)
        self.thread.start()
        # Chờ tối đa 3s để pipeline khởi động
        for _ in range(30):
            if self.running or self.error:
                break
            time.sleep(0.1)

    def stop(self):
        if self.pipeline and self.running:
            self.pipeline.stop_event.set()
        self.running = False

    def is_alive(self):
        return self.thread is not None and self.thread.is_alive()


def get_manager() -> PipelineManager:
    if "pipeline_mgr" not in st.session_state:
        st.session_state["pipeline_mgr"] = PipelineManager()
    return st.session_state["pipeline_mgr"]


# ══════════════════════════════════════════════
# ĐỌC DỮ LIỆU
# ══════════════════════════════════════════════
@st.cache_data(ttl=2)
def load_ipmac():
    if not IPMAC_FILE.exists():
        return [], ""
    try:
        data = json.loads(IPMAC_FILE.read_text(encoding="utf-8"))
        rows = []
        for e in data.get("entries", []):
            st_raw = e.get("status", "OK")
            icon   = {"ATTACK":"🔴 ATTACK","SUSPICIOUS":"⚠️ SUSPICIOUS"}.get(st_raw,"✅ OK")
            rows.append({
                "IP"          : e["ip"],
                "MAC hiện tại": e["mac_current"],
                "Tất cả MACs" : ", ".join(e.get("macs_seen",[e["mac_current"]])),
                "Số MAC"      : e["n_macs"],
                "Trạng thái"  : icon,
                "Lần cuối"    : e.get("last_seen","--"),
            })
        return rows, data.get("updated_at","")
    except Exception:
        return [], ""


@st.cache_data(ttl=2)
def load_log(max_rows: int = 300):
    if not LOG_FILE.exists():
        return pd.DataFrame()
    records = []
    with open(LOG_FILE, "r", encoding="utf-8") as f:
        lines = f.readlines()
    for line in lines[-max_rows:]:
        line = line.strip()
        if not line:
            continue
        try:
            r = json.loads(line)
            if "ensemble" in r and "final_verdict" not in r:
                r["final_verdict"] = int(r["ensemble"].get("prediction", 0))
            r.setdefault("final_verdict", 0)
            r.setdefault("ground_truth",  r["final_verdict"])
            records.append(r)
        except Exception:
            pass
    if not records:
        return pd.DataFrame()
    df = pd.DataFrame(records)
    df["datetime"] = pd.to_datetime(df["datetime"])
    return df


def load_config() -> dict:
    try:
        return json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {
            "max_observed_rate": 200.0,
            "dynamic_scale": 1.0,
            "base_thresholds": {
                "mac_change":2,"unsolicited":5,
                "unique_mac":2,"gratuitous":3,"reply_rate":0.7,
            }
        }


def save_config(cfg: dict):
    tmp = CONFIG_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(cfg, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, CONFIG_FILE)


# ══════════════════════════════════════════════
# SIDEBAR
# ══════════════════════════════════════════════
mgr = get_manager()

with st.sidebar:
    st.markdown("## 🛡️ ARP Live Control")

    # ── PIPELINE CONTROL ──
    st.markdown("---")
    st.markdown("### 🚀 Pipeline")

    ifaces = get_interfaces()
    iface_labels = [label for label, _ in ifaces]
    iface_names  = [name  for _, name  in ifaces]

    # Tìm index mặc định (ưu tiên card có C29AACAD)
    default_idx = 0
    for i, name in enumerate(iface_names):
        if "C29AACAD" in name or "Wi-Fi" in name.lower() or "Wireless" in name.lower():
            default_idx = i
            break

    selected_label = st.selectbox("🌐 Network Interface", iface_labels, index=default_idx)
    selected_iface = iface_names[iface_labels.index(selected_label)]

    st.caption(f"`{selected_iface}`")

    col_det = st.columns(1)[0]
    detector = st.selectbox(
        "🤖 Detector",
        ["ensemble","rule","rf","if","ae"],
        index=0,
        help="ensemble=tất cả vote | rule/rf/if/ae=chỉ dùng 1 model"
    )
    disable_rule = st.checkbox("🚫 Tắt Rule-Based (AI only)", value=False)

    col_s, col_x = st.columns(2)
    with col_s:
        start_btn = st.button("▶️ Bắt đầu", use_container_width=True, type="primary",
                              disabled=mgr.is_alive())
    with col_x:
        stop_btn  = st.button("⏹️ Dừng",    use_container_width=True,
                              disabled=not mgr.is_alive())

    if start_btn:
        mgr.start(iface=selected_iface, disable_rule=disable_rule, detector=detector)
        st.rerun()

    if stop_btn:
        mgr.stop()
        st.rerun()

    # Trạng thái pipeline
    if mgr.error:
        st.error(f"❌ Lỗi: {mgr.error}")
    elif mgr.is_alive() and mgr.running:
        st.success(f"✅ Pipeline đang chạy\n\nBắt đầu: {mgr.started_at.strftime('%H:%M:%S') if mgr.started_at else '--'}")
    elif mgr.is_alive() and not mgr.running:
        st.warning("⏳ Đang khởi động...")
    else:
        st.info("⏸️ Pipeline chưa chạy")

    # ── NGƯỠNG MODEL ──
    st.markdown("---")
    st.markdown("### 🎯 Ngưỡng quyết định các Model")
    st.caption("Nhấn **💾 Lưu** → pipeline hot-reload ngay")

    cfg = load_config()
    mt  = cfg.get("model_thresholds", {})
    base = cfg.get("base_thresholds", {})
    dyn_scale    = float(cfg.get("dynamic_scale", 1.0))
    max_obs_rate = float(cfg.get("max_observed_rate", 200.0))

    # Tải mạng hiện tại (từ F8 window cuối)
    _last_log = load_log(max_rows=5)
    _f8_now   = 0.0
    if not _last_log.empty:
        _fr = _last_log.iloc[-1].get("features", {})
        _f8_now = float(_fr.get("F8", 0)) if isinstance(_fr, dict) else 0.0
    load_factor   = _f8_now / max(max_obs_rate, 1.0)
    scale_applied = load_factor * dyn_scale

    st.markdown(f"""
    <div style="background:#1e2a3a;border-radius:8px;padding:8px 12px;
                margin-bottom:10px;font-size:.8em;line-height:1.6">
        <b style="color:#a8b2d8">📡 Tải mạng</b> &nbsp;
        <span style="color:#64ffda">F8={_f8_now:.1f} pkt/s</span> →
        <span style="color:#f39c12">load={load_factor:.2f}</span> →
        <span style="color:#e94560">scale=×{1+scale_applied:.2f}</span>
    </div>
    """, unsafe_allow_html=True)

    st.markdown("**🔴 Rule-Based**")
    new_rule_triggers = st.slider(
        "Số rules kích hoạt tối thiểu → ATTACK",
        1, 6, int(mt.get("rule_min_triggers", 2)), 1,
        help="6 rules tổng: mac_change, unsolicited, unique_mac, gratuitous, reply_rate, ip_conflict"
    )
    st.caption(f"Hiện tại: ≥ {new_rule_triggers}/6 rules → ATTACK")

    st.markdown("**🟢 Random Forest**")
    new_rf = st.slider(
        "RF score threshold", 0.0, 1.0,
        float(mt.get("rf_score", 0.5)), 0.05,
        help="predict_proba(attack) ≥ ngưỡng → ATTACK"
    )
    st.caption(f"P(attack) ≥ {new_rf:.2f} → vote ATTACK")

    st.markdown("**🔵 Isolation Forest**")
    new_if = st.slider(
        "IF score threshold", 0.0, 1.0,
        float(mt.get("if_score", 0.5)), 0.05,
        help="Normalized anomaly score ≥ ngưỡng → ATTACK"
    )
    st.caption(f"anomaly_score ≥ {new_if:.2f} → vote ATTACK")

    st.markdown("**🟣 Autoencoder**")
    _ae_default = float(mt.get("ae_score", -1.0))
    _ae_display = _ae_default if _ae_default >= 0 else 0.5
    new_ae = st.slider(
        "AE reconstruction error threshold", 0.0, 1.0,
        _ae_display, 0.05,
        help="MSE reconstruction error ≥ ngưỡng → ATTACK. -1 = dùng ngưỡng từ model gốc"
    )
    use_model_ae = st.checkbox("Dùng ngưỡng AE từ model gốc", value=(_ae_default < 0))
    ae_final = -1.0 if use_model_ae else new_ae

    st.markdown("**⚖️ Ensemble**")
    new_min_votes = st.slider(
        "Số votes tối thiểu → ATTACK", 1, 4,
        int(mt.get("ensemble_min_votes", 3)), 1,
        help="Trong 4 models, cần ít nhất N votes ATTACK (+ Rule phải ATTACK)"
    )
    st.caption(f"≥ {new_min_votes}/4 votes AND Rule=ATTACK → ATTACK")

    st.markdown("---")
    st.markdown("**⚙️ Dynamic Scale** _(Rule-Based)_")
    new_dyn = st.slider("dynamic_scale", 0.0, 3.0, dyn_scale, 0.1,
                        help="Ngưỡng rule tăng theo tải: threshold = base × (1 + load × scale)")
    eff_unsol = base.get("unsolicited", 5) * (1 + scale_applied)
    st.caption(f"VD: unsolicited base={base.get('unsolicited',5)} → hiệu lực={eff_unsol:.1f} (tải {load_factor:.0%})")

    col_sv, col_rs = st.columns(2)
    with col_sv:
        if st.button("💾 Lưu", use_container_width=True, type="primary"):
            save_config({
                "max_observed_rate": max_obs_rate,
                "dynamic_scale"    : new_dyn,
                "base_thresholds"  : base,
                "model_thresholds" : {
                    "rule_min_triggers" : new_rule_triggers,
                    "rf_score"          : round(new_rf, 2),
                    "if_score"          : round(new_if, 2),
                    "ae_score"          : round(ae_final, 3),
                    "ensemble_min_votes": new_min_votes,
                }
            })
            st.success("✅ Đã lưu! Pipeline reload ngay.")
            st.cache_data.clear()
    with col_rs:
        if st.button("↩️ Reset", use_container_width=True):
            save_config({
                "max_observed_rate": 200.0,
                "dynamic_scale": 1.0,
                "base_thresholds": {
                    "mac_change":2,"unsolicited":5,
                    "unique_mac":2,"gratuitous":3,"reply_rate":0.7,
                },
                "model_thresholds": {
                    "rule_min_triggers":2,
                    "rf_score":0.5,"if_score":0.5,
                    "ae_score":-1.0,"ensemble_min_votes":3,
                }
            })
            st.success("Reset!")
            st.cache_data.clear()
            st.rerun()

    # ── THREADS ──
    st.markdown("---")
    st.markdown("### 🧵 Threads")
    alive = mgr.is_alive() and mgr.running
    badge = "badge-running" if alive else "badge-stopped"
    label = "RUNNING" if alive else "STOPPED"
    for t1, t2 in [("Thread 1","Sniffer"),("Thread 2","Updater"),("Thread 3","Classifier")]:
        c1, c2 = st.columns(2)
        c1.markdown(f"**{t1}**<br>{t2}", unsafe_allow_html=True)
        c2.markdown(f'<span class="{badge}">{label}</span>', unsafe_allow_html=True)

    # ── REFRESH ──
    st.markdown("---")
    auto_refresh = st.checkbox("🔄 Auto refresh (3s)", value=True)
    if st.button("🔃 Refresh ngay"):
        st.cache_data.clear()
        st.rerun()
    st.caption(f"🕐 {datetime.now().strftime('%H:%M:%S')}")


# ══════════════════════════════════════════════
# HEADER
# ══════════════════════════════════════════════
st.markdown("""
<div class="main-header">
    <h1>🛡️ ARP SPOOFING DETECTION — LIVE</h1>
    <p>All-in-one | Chỉ cần 1 lệnh | Real-time AI Detection</p>
</div>
""", unsafe_allow_html=True)

# ══════════════════════════════════════════════
# LOAD DATA
# ══════════════════════════════════════════════
ipmac_rows, ipmac_updated = load_ipmac()
df = load_log()

# ══════════════════════════════════════════════
# TRẠNG THÁI BANNER
# ══════════════════════════════════════════════
attack_n     = sum(1 for r in ipmac_rows if "ATTACK"     in r["Trạng thái"])
suspicious_n = sum(1 for r in ipmac_rows if "SUSPICIOUS" in r["Trạng thái"])

if not (mgr.is_alive() and mgr.running):
    st.warning("⏸️ Pipeline chưa chạy — nhấn **▶️ Bắt đầu** ở sidebar")
elif attack_n:
    st.error(f"🔴 **ARP SPOOFING DETECTED** — {attack_n} IP đang bị giả mạo!")
elif suspicious_n:
    st.warning(f"⚠️ {suspicious_n} IP nghi ngờ — MAC thay đổi bất thường")
else:
    st.success("✅ Mạng bình thường — không phát hiện ARP Spoofing")

# ══════════════════════════════════════════════
# ROW 1: METRICS
# ══════════════════════════════════════════════
now       = datetime.now()
total_win = len(df)
total_al  = int(df["final_verdict"].sum()) if not df.empty else 0
last_60   = df[df["datetime"] >= now - timedelta(seconds=60)] if not df.empty else pd.DataFrame()
alerts_60 = int(last_60["final_verdict"].sum()) if not last_60.empty else 0
last_row  = df.iloc[-1].to_dict() if not df.empty else {}
last_verd = int(last_row.get("final_verdict", 0))
last_lat  = float(last_row.get("latency_ms", 0))

st.subheader("📊 Tổng quan")
c1,c2,c3,c4,c5 = st.columns(5)
with c1:
    st.metric("🚨 Alerts (60s)", alerts_60)
with c2:
    st.metric("🪟 Windows", total_win)
with c3:
    st.metric("⚠️ Tổng Alerts", total_al)
with c4:
    st.metric("Window cuối", "🔴 ATTACK" if last_verd else "🟢 NORMAL")
with c5:
    st.metric("⏱️ Latency", f"{last_lat:.1f} ms")

# ══════════════════════════════════════════════
# ROW 2: WINDOW CUỐI + IP-MAC TABLE
# ══════════════════════════════════════════════
col_win, col_ipmac = st.columns([1, 1])

with col_win:
    st.subheader("🔍 Window cuối cùng")
    if last_row:
        ms    = last_row.get("model_scores", {})
        feats = last_row.get("features", {})

        def _sc(m):
            v = ms.get(m, {})
            return float(v.get("score", 0)) if isinstance(v, dict) else 0.0
        def _pr(m):
            v = ms.get(m, {})
            return int(v.get("pred", 0)) if isinstance(v, dict) else 0

        r_sc, r_p   = _sc("rule_based"),       _pr("rule_based")
        rf_sc, rf_p = _sc("random_forest"),     _pr("random_forest")
        if_sc, if_p = _sc("isolation_forest"),  _pr("isolation_forest")
        ae_sc, ae_p = _sc("autoencoder"),       _pr("autoencoder")
        votes = r_p + rf_p + if_p + ae_p

        f2  = feats.get("F2", 0) if isinstance(feats, dict) else 0
        f3  = feats.get("F3", 0) if isinstance(feats, dict) else 0
        f8  = feats.get("F8", 0) if isinstance(feats, dict) else 0
        dt_s = str(last_row.get("datetime",""))[:19]

        # Lấy detector từ pipeline đang chạy
        cur_detector = mgr.pipeline.detector if (mgr.pipeline and mgr.running) else "ensemble"

        # Nhãn quyết định đúng theo detector
        _detector_labels = {
            "ensemble": f"{votes}/4 votes (ensemble)",
            "rule"    : f"Rule-Based quyết định",
            "rf"      : f"Random Forest quyết định (score={rf_sc:.3f})",
            "if"      : f"Isolation Forest quyết định (score={if_sc:.3f})",
            "ae"      : f"Autoencoder quyết định (score={ae_sc:.3f})",
        }
        decision_label = _detector_labels.get(cur_detector, f"{votes}/4 votes")

        box_cls = "alert-box" if last_verd else "normal-box"
        icon2   = "🔴 ATTACK" if last_verd else "🟢 NORMAL"

        st.markdown(f"""
        <div class="{box_cls}">
            <h4>{icon2} [{dt_s}]</h4>
            <p><b>Detector: {cur_detector.upper()}</b> → {decision_label}</p>
            <p>Rule={r_sc:.3f}({'✓' if r_p else '✗'}) &nbsp;
               RF={rf_sc:.3f}({'✓' if rf_p else '✗'}) &nbsp;
               IF={if_sc:.3f}({'✓' if if_p else '✗'}) &nbsp;
               AE={ae_sc:.3f}({'✓' if ae_p else '✗'})</p>
            <p>F2(reply_rate)={f2:.3f} | F3={f3} | F8={f8:.1f} pkt/s</p>
            <p>⏱️ Latency: {last_lat:.1f} ms</p>
        </div>
        """, unsafe_allow_html=True)

        # Đánh dấu model nào đang quyết định
        def _role(model_key):
            if cur_detector == "ensemble": return "🗳️ vote"
            if cur_detector == model_key:  return "⭐ quyết định"
            return "📊 tham khảo"

        score_df = pd.DataFrame([
            {"Model":"Rule-Based",       "Score":r_sc,  "Kết quả":"ATTACK" if r_p  else "normal", "Vai trò":_role("rule")},
            {"Model":"Random Forest",    "Score":rf_sc, "Kết quả":"ATTACK" if rf_p else "normal", "Vai trò":_role("rf")},
            {"Model":"Isolation Forest", "Score":if_sc, "Kết quả":"ATTACK" if if_p else "normal", "Vai trò":_role("if")},
            {"Model":"Autoencoder",      "Score":ae_sc, "Kết quả":"ATTACK" if ae_p else "normal", "Vai trò":_role("ae")},
        ])
        def _hl(s):
            return ["color:red;font-weight:bold" if v=="ATTACK" else "" for v in s]
        try:
            st.dataframe(score_df.style.apply(_hl, subset=["Kết quả"])
                                       .format({"Score":"{:.4f}"}),
                         use_container_width=True, hide_index=True, height=200)
        except Exception:
            st.dataframe(score_df, use_container_width=True, hide_index=True, height=200)
    else:
        st.info("Chưa có window — cần chờ 10 giây đầu sau khi bắt đầu")

with col_ipmac:
    st.subheader("📋 IP–MAC Table")
    if ipmac_updated:
        st.caption(f"🟢 Live — cập nhật: {ipmac_updated}")
    else:
        st.caption("🟡 Chưa có dữ liệu")

    if ipmac_rows:
        df_ip = pd.DataFrame(ipmac_rows)
        def _sty(row):
            s = str(row.get("Trạng thái",""))
            if "ATTACK"     in s: return ["background-color:#f8d7da"]*len(row)
            if "SUSPICIOUS" in s: return ["background-color:#fff3cd"]*len(row)
            return [""]*len(row)
        try:
            st.dataframe(df_ip.style.apply(_sty, axis=1),
                         use_container_width=True, hide_index=True, height=210)
        except Exception:
            st.dataframe(df_ip, use_container_width=True, hide_index=True, height=210)

        if attack_n:
            st.error(f"🔴 {attack_n} IP đang bị ARP Spoofing!")
        elif suspicious_n:
            st.warning(f"⚠️ {suspicious_n} IP nghi ngờ")
        else:
            st.success("✅ Tất cả IP–MAC bình thường")
    else:
        st.info("Bảng IP-MAC trống — đang chờ dữ liệu từ pipeline")

    # Ngưỡng model hiện tại (xem nhanh)
    cur_cfg = load_config()
    cur_mt  = cur_cfg.get("model_thresholds", {})
    st.markdown("**Ngưỡng model đang áp dụng:**")
    ca, cb = st.columns(2)
    with ca:
        st.caption(f"Rule: ≥{cur_mt.get('rule_min_triggers',2)}/6 rules")
        st.caption(f"RF score ≥ {cur_mt.get('rf_score',0.5)}")
        st.caption(f"IF score ≥ {cur_mt.get('if_score',0.5)}")
    with cb:
        ae_thr = cur_mt.get('ae_score',-1)
        st.caption(f"AE: {'model gốc' if ae_thr < 0 else f'≥ {ae_thr}'}")
        st.caption(f"Ensemble: ≥{cur_mt.get('ensemble_min_votes',3)}/4 votes")
        st.caption(f"dyn_scale: {cur_cfg.get('dynamic_scale',1.0)}")


# ══════════════════════════════════════════════
# ROW 3: TIMELINE (có thể ẩn/hiện)
# ══════════════════════════════════════════════
with st.expander("📈 Model Scores theo thời gian", expanded=False):
    if len(df) > 1:
        times = df["datetime"].tolist()
        recs  = df.to_dict("records")

        def _get(r, model):
            ms = r.get("model_scores", {})
            v  = ms.get(model, {})
            return float(v.get("score", 0)) if isinstance(v, dict) else 0.0

        r_s  = [_get(r,"rule_based")       for r in recs]
        rf_s = [_get(r,"random_forest")    for r in recs]
        if_s = [_get(r,"isolation_forest") for r in recs]
        ae_s = [_get(r,"autoencoder")      for r in recs]
        verd = df["final_verdict"].tolist()

        fig = make_subplots(rows=2, cols=1, shared_xaxes=True,
                            vertical_spacing=0.08,
                            subplot_titles=("Model Scores (0→1)","Final Verdict"))

        for scores, name, color in [
            (r_s, "Rule-Based","#e74c3c"),
            (rf_s,"Random Forest","#2ecc71"),
            (if_s,"Isolation Forest","#3498db"),
            (ae_s,"Autoencoder","#9b59b6"),
        ]:
            fig.add_trace(go.Scatter(x=times, y=scores, name=name, mode="lines",
                                      line=dict(color=color, width=2)), row=1, col=1)

        fig.add_hline(y=0.5, line_dash="dash", line_color="gray",
                      opacity=0.5, row=1, col=1)
        fig.add_trace(go.Bar(
            x=times, y=verd, name="Alert",
            marker_color=["#e74c3c" if v else "#2ecc71" for v in verd],
            opacity=0.85), row=2, col=1)

        fig.update_layout(height=400, showlegend=True,
                          legend=dict(orientation="h", y=1.05),
                          plot_bgcolor="white", paper_bgcolor="white",
                          margin=dict(l=10,r=10,t=40,b=10))
        fig.update_yaxes(range=[0,1.1], row=1, col=1)
        fig.update_yaxes(range=[0,1.5], row=2, col=1)
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.info("Cần ít nhất 2 windows để vẽ biểu đồ")

# ══════════════════════════════════════════════
# ROW 4: FEATURES + ALERT LOG
# ══════════════════════════════════════════════
with st.expander("🔬 Features (window cuối)", expanded=False):
    if last_row:
        feats = last_row.get("features", {})
        if isinstance(feats, dict) and feats:
            feat_names = ["F1","F2","F3","F4","F5","F6","F7","F8"]
            feat_vals  = [feats.get(f, 0) for f in feat_names]
            color = "#e74c3c" if last_verd else "#2ecc71"
            fig2 = go.Figure(go.Bar(
                x=feat_names, y=feat_vals,
                marker_color=color, opacity=0.8,
                text=[f"{v:.3f}" for v in feat_vals],
                textposition="outside"
            ))
            fig2.update_layout(
                height=280,
                title=f"{'🔴 ATTACK' if last_verd else '🟢 Normal'}",
                plot_bgcolor="white", paper_bgcolor="white",
                margin=dict(l=10,r=10,t=40,b=10), showlegend=False,
            )
            st.plotly_chart(fig2, use_container_width=True)

with st.container():
    st.subheader("📋 Alerts gần đây")

st.subheader("📋 Alerts gần đây")
if not df.empty:
        alerts_df = df[df["final_verdict"]==1].tail(8)
        if alerts_df.empty:
            st.success("✅ Không có alert — mạng bình thường")
        else:
            for _, row in alerts_df.iloc[::-1].iterrows():
                dt_str = row["datetime"].strftime("%H:%M:%S") \
                         if hasattr(row["datetime"],"strftime") else str(row["datetime"])[:19]
                ms_r   = row.get("model_scores", {})
                lat    = float(row.get("latency_ms", 0))
                feats_r= row.get("features", {})
                f2 = feats_r.get("F2",0) if isinstance(feats_r,dict) else 0
                f3 = feats_r.get("F3",0) if isinstance(feats_r,dict) else 0
                votes_r = sum(
                    ms_r.get(m,{}).get("pred",0) if isinstance(ms_r.get(m),dict) else 0
                    for m in ("rule_based","random_forest","isolation_forest","autoencoder")
                )
                st.markdown(f"""
                <div class="alert-box">
                    <h4>🔴 ATTACK [{dt_str}] — {votes_r}/4 votes</h4>
                    <p>F2(reply_rate)={f2:.3f} | F3={f3}</p>
                    <p>⏱️ Latency: {lat:.1f} ms</p>
                </div>
                """, unsafe_allow_html=True)
else:
    st.info("Chưa có log (chờ window đầu tiên)")

# ══════════════════════════════════════════════
# ROW 5: MODEL PERFORMANCE
# ══════════════════════════════════════════════
st.subheader("🏆 Model Performance (evaluation_results.csv)")

perf = pd.DataFrame({
    "Model"      : ["Rule-Based","Isolation Forest","Random Forest","Autoencoder","Ensemble"],
    "Precision"  : [1.000, 0.959, 1.000, 0.976, 1.000],
    "Recall"     : [0.854, 0.854, 0.988, 0.988, 0.963],
    "F1-Score"   : [0.921, 0.903, 0.994, 0.982, 0.981],
    "FAR"        : [0.000, 0.060, 0.000, 0.040, 0.000],
    "AUC"        : [0.962, 0.942, 0.996, 0.997, 0.996],
    "Latency(ms)": [11.8,  36.3,  27.8,  55.2,  64.6],
})

def _hl(s):
    if s.name in ("Precision","Recall","F1-Score","AUC"):
        best = s == s.max()
    elif s.name in ("FAR","Latency(ms)"):
        best = s == s.min()
    else:
        return [""]*len(s)
    return ["background-color:#d4edda;font-weight:bold" if b else "" for b in best]

fmt = {"Precision":"{:.3f}","Recall":"{:.3f}","F1-Score":"{:.3f}",
       "FAR":"{:.3f}","AUC":"{:.3f}","Latency(ms)":"{:.1f}"}
try:
    st.dataframe(perf.style.apply(_hl).format(fmt),
                 use_container_width=True, hide_index=True, height=210)
except Exception:
    for col,f in fmt.items():
        perf[col] = perf[col].map(f.format)
    st.dataframe(perf, use_container_width=True, hide_index=True, height=210)

st.caption("💡 Random Forest: F1=0.994 cao nhất | Rule-Based: Latency=11.8ms nhanh nhất | Ensemble: không FP")

# ══════════════════════════════════════════════
# AUTO REFRESH
# ══════════════════════════════════════════════
if auto_refresh:
    time.sleep(3)
    st.rerun()
