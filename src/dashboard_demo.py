"""
╔══════════════════════════════════════════════════════════════╗
║  DASHBOARD DEMO — STANDALONE (không cần chạy pipeline)     ║
║  Chạy: streamlit run src/dashboard_demo.py                  ║
║                                                              ║
║  Tính năng:                                                  ║
║  - Giả lập toàn bộ pipeline: Normal → Attack → Normal       ║
║  - Hiển thị real-time: IP-MAC table, model scores,          ║
║    feature chart, alert history                              ║
║  - Nút điều khiển: Start / Stop Attack / Reset              ║
║  - Dùng để demo / vấn đáp mà không cần Kali hay Scapy       ║
╚══════════════════════════════════════════════════════════════╝
"""

import json
import random
import time
from datetime import datetime, timedelta

import numpy as np
import pandas as pd
import plotly.graph_objects as go
import streamlit as st
from plotly.subplots import make_subplots

# ══════════════════════════════════════════════
# CẤU HÌNH TRANG
# ══════════════════════════════════════════════
st.set_page_config(
    page_title="ARP Demo",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown("""
<style>
.main-header {
    background: linear-gradient(135deg,#1a1a2e,#16213e,#0f3460);
    padding:18px 28px; border-radius:12px; margin-bottom:18px; text-align:center;
}
.main-header h1 { color:#e94560; font-size:2em; margin:0; font-weight:800; letter-spacing:2px; }
.main-header p  { color:#a8b2d8; margin:4px 0 0 0; font-size:.95em; }

.badge-running { background:#2ecc71; color:#fff; padding:3px 10px;
                 border-radius:20px; font-size:.8em; font-weight:bold; }
.badge-attack  { background:#e74c3c; color:#fff; padding:3px 10px;
                 border-radius:20px; font-size:.8em; font-weight:bold;
                 animation:blink 1s step-start infinite; }
@keyframes blink { 50%{opacity:0;} }

.alert-box {
    background:#fff5f5; border:2px solid #e74c3c; border-radius:10px;
    padding:14px 18px; margin:6px 0;
}
.alert-box h4 { color:#e74c3c; margin:0 0 6px 0; }
.alert-box p  { color:#555; margin:2px 0; font-size:.88em; }
.normal-box {
    background:#f0fff4; border:2px solid #2ecc71; border-radius:10px;
    padding:14px 18px; margin:6px 0;
}
.normal-box h4 { color:#27ae60; margin:0 0 4px 0; }
.normal-box p  { color:#555; margin:2px 0; font-size:.88em; }

.step-box {
    background:#eef2ff; border-left:4px solid #3b82f6;
    border-radius:8px; padding:10px 14px; margin:4px 0; font-size:.88em;
}
</style>
""", unsafe_allow_html=True)

# ══════════════════════════════════════════════
# SESSION STATE — lưu trạng thái giữa các rerun
# ══════════════════════════════════════════════
def _init():
    defaults = {
        "attack_on"   : False,
        "tick"        : 0,
        "history"     : [],   # list[dict] mỗi window
        "ipmac"       : _make_ipmac(attack=False),
        "last_alert_t": None,
        "scenario"    : "normal",  # normal | ramp_up | attack | cool_down
        "scenario_tick": 0,
    }
    for k, v in defaults.items():
        if k not in st.session_state:
            st.session_state[k] = v

_init()


# ══════════════════════════════════════════════
# HELPER: sinh dữ liệu 1 window
# ══════════════════════════════════════════════
GATEWAY_IP  = "192.168.1.1"
GATEWAY_MAC = "aa:bb:cc:dd:ee:ff"
KALI_MAC    = "00:0c:29:aa:bb:cc"
HOST_IP     = "192.168.1.100"
HOST_MAC    = "11:22:33:44:55:66"

def _make_ipmac(attack: bool):
    if attack:
        return [
            {"IP": GATEWAY_IP,  "MAC hiện tại": KALI_MAC,
             "Tất cả MACs": f"{GATEWAY_MAC}, {KALI_MAC}",
             "Số MAC": 2, "Trạng thái": "🔴 ATTACK"},
            {"IP": HOST_IP,     "MAC hiện tại": HOST_MAC,
             "Tất cả MACs": HOST_MAC,
             "Số MAC": 1, "Trạng thái": "✅ OK"},
        ]
    return [
        {"IP": GATEWAY_IP, "MAC hiện tại": GATEWAY_MAC,
         "Tất cả MACs": GATEWAY_MAC,
         "Số MAC": 1, "Trạng thái": "✅ OK"},
        {"IP": HOST_IP,    "MAC hiện tại": HOST_MAC,
         "Tất cả MACs": HOST_MAC,
         "Số MAC": 1, "Trạng thái": "✅ OK"},
    ]


def _gen_window(attack: bool, intensity: float = 1.0):
    """Sinh 1 window dict. intensity: 0=borderline, 1=full attack."""
    t = datetime.now()
    rng = random.Random()

    if attack:
        f1 = rng.randint(0, 2)
        f2 = min(1.0, 0.85 + 0.15 * intensity + rng.gauss(0, 0.03))
        f3 = int(55 * intensity + rng.gauss(0, 5))
        f4 = 1.0 + 0.3 * intensity
        f5 = 1
        f6 = max(0.001, 0.003 + rng.gauss(0, 0.001))
        f7 = rng.randint(0, 3)
        f8 = max(2, 8 - 5 * intensity + rng.gauss(0, 1))

        rule_score = min(1.0, 0.78 + 0.2 * intensity + rng.gauss(0, 0.04))
        rf_score   = min(1.0, 0.82 + 0.15 * intensity + rng.gauss(0, 0.04))
        if_score   = min(1.0, 0.75 + 0.2 * intensity + rng.gauss(0, 0.05))
        ae_score   = min(1.0, 0.80 + 0.17 * intensity + rng.gauss(0, 0.04))

        rule_pred = 1 if rule_score > 0.5 else 0
        rf_pred   = 1 if rf_score   > 0.5 else 0
        if_pred   = 1 if if_score   > 0.5 else 0
        ae_pred   = 1 if ae_score   > 0.5 else 0
        votes     = rule_pred + rf_pred + if_pred + ae_pred
        verdict   = 1 if (votes >= 3 and rule_pred == 1) else 0
        latency   = rng.uniform(200, 600)
    else:
        f1 = 0
        f2 = rng.uniform(0.15, 0.38)
        f3 = rng.randint(1, 10)
        f4 = 1.0
        f5 = 0
        f6 = rng.uniform(0.04, 0.15)
        f7 = rng.randint(0, 1)
        f8 = rng.uniform(20, 45)

        rule_score = rng.uniform(0.02, 0.20)
        rf_score   = rng.uniform(0.03, 0.18)
        if_score   = rng.uniform(0.02, 0.22)
        ae_score   = rng.uniform(0.02, 0.15)

        rule_pred = rf_pred = if_pred = ae_pred = 0
        votes   = 0
        verdict = 0
        latency = rng.uniform(10, 40)

    return {
        "datetime"     : t,
        "timestamp"    : t.timestamp(),
        "final_verdict": verdict,
        "ground_truth" : 1 if attack else 0,
        "latency_ms"   : latency,
        "votes"        : votes,
        "model_scores" : {
            "rule_based"      : {"pred": rule_pred, "score": round(rule_score, 4)},
            "random_forest"   : {"pred": rf_pred,   "score": round(rf_score,   4)},
            "isolation_forest": {"pred": if_pred,   "score": round(if_score,   4)},
            "autoencoder"     : {"pred": ae_pred,   "score": round(ae_score,   4)},
        },
        "features": {
            "F1": f1, "F2": round(f2, 3), "F3": f3,
            "F4": round(f4, 3), "F5": f5,
            "F6": round(f6, 4), "F7": f7, "F8": round(f8, 2),
        },
    }


def _advance_scenario():
    """Cập nhật scenario theo tick và trạng thái attack_on."""
    ss = st.session_state
    ss["tick"] += 1
    sc  = ss["scenario"]
    stk = ss["scenario_tick"]

    if ss["attack_on"]:
        if sc == "normal":
            ss["scenario"]      = "ramp_up"
            ss["scenario_tick"] = 0
        elif sc == "ramp_up":
            if stk >= 3:
                ss["scenario"]      = "attack"
                ss["scenario_tick"] = 0
            else:
                ss["scenario_tick"] += 1
        elif sc == "attack":
            ss["scenario_tick"] += 1
    else:
        if sc in ("attack", "ramp_up"):
            ss["scenario"]      = "cool_down"
            ss["scenario_tick"] = 0
        elif sc == "cool_down":
            if stk >= 3:
                ss["scenario"]      = "normal"
                ss["scenario_tick"] = 0
            else:
                ss["scenario_tick"] += 1
        else:
            ss["scenario_tick"] += 1

    sc = ss["scenario"]
    stk = ss["scenario_tick"]

    if sc == "normal":
        w = _gen_window(attack=False)
        ss["ipmac"] = _make_ipmac(attack=False)
    elif sc == "ramp_up":
        intensity = (stk + 1) / 4.0
        w = _gen_window(attack=True, intensity=intensity * 0.7)
        ss["ipmac"] = _make_ipmac(attack=(stk >= 2))
    elif sc == "attack":
        w = _gen_window(attack=True, intensity=1.0)
        ss["ipmac"] = _make_ipmac(attack=True)
        if w["final_verdict"]:
            ss["last_alert_t"] = datetime.now()
    else:  # cool_down
        w = _gen_window(attack=False)
        ss["ipmac"] = _make_ipmac(attack=False)

    ss["history"].append(w)
    if len(ss["history"]) > 200:
        ss["history"] = ss["history"][-200:]

    return w


# ══════════════════════════════════════════════
# SIDEBAR
# ══════════════════════════════════════════════
with st.sidebar:
    st.markdown("## 🛡️ ARP Demo Panel")
    st.markdown("---")

    st.markdown("### 🎮 Điều khiển tấn công")

    col_a, col_b = st.columns(2)
    with col_a:
        if st.button("⚔️ Bắt đầu\nTấn công", use_container_width=True,
                     type="primary"):
            st.session_state["attack_on"] = True
    with col_b:
        if st.button("✋ Dừng\nTấn công", use_container_width=True):
            st.session_state["attack_on"] = False

    if st.button("🔄 Reset tất cả", use_container_width=True):
        for k in ["attack_on","tick","history","last_alert_t","scenario","scenario_tick"]:
            del st.session_state[k]
        _init()
        st.rerun()

    st.markdown("---")
    sc = st.session_state["scenario"]
    sc_labels = {
        "normal"   : ("🟢 Bình thường",  "green"),
        "ramp_up"  : ("🟡 Đang leo thang","orange"),
        "attack"   : ("🔴 ĐANG TẤN CÔNG","red"),
        "cool_down": ("🟡 Hạ nhiệt",     "orange"),
    }
    sc_text, sc_col = sc_labels.get(sc, ("?","gray"))
    st.markdown(f"**Trạng thái:** :{sc_col}[{sc_text}]")
    st.markdown(f"**Tick:** {st.session_state['tick']}")
    st.markdown(f"**Windows:** {len(st.session_state['history'])}")

    st.markdown("---")
    st.markdown("### 🧵 Trạng thái Threads")
    thread_names = [("Thread 1","Sniffer"),("Thread 2","Updater"),("Thread 3","Classifier")]
    badge_class = "badge-attack" if sc == "attack" else "badge-running"
    for t1, t2 in thread_names:
        c1, c2 = st.columns(2)
        c1.markdown(f"**{t1}**<br>{t2}", unsafe_allow_html=True)
        c2.markdown(f'<span class="{badge_class}">RUNNING</span>',
                    unsafe_allow_html=True)

    st.markdown("---")
    st.markdown("### 📚 Thông tin đề bài")
    with st.expander("Yêu cầu đề"):
        st.markdown("""
- **4 models**: Rule-Based, Isolation Forest, Random Forest, Autoencoder
- **Ensemble voting**: ≥3/4 vote AND Rule=ATTACK
- **Sliding window**: 10 giây, 8 features (F1–F8)
- **Dynamic threshold**: `base × (1 + load × scale)`
- **So sánh**: Rule-Based vs AI-Based
        """)

    refresh_speed = st.slider("⏱️ Tốc độ (giây/window)", 0.5, 5.0, 2.0, 0.5)
    st.caption(f"🕐 {datetime.now().strftime('%H:%M:%S')}")

# ══════════════════════════════════════════════
# HEADER
# ══════════════════════════════════════════════
st.markdown("""
<div class="main-header">
    <h1>🛡️ ARP SPOOFING DETECTION — DEMO</h1>
    <p>Standalone Demo | Không cần pipeline | AI-Powered Detection</p>
</div>
""", unsafe_allow_html=True)

# Advance 1 window mỗi rerun
current_window = _advance_scenario()
history = st.session_state["history"]
df = pd.DataFrame(history)

# ══════════════════════════════════════════════
# ROW 0: CẢNH BÁO TRẠNG THÁI LỚN
# ══════════════════════════════════════════════
sc = st.session_state["scenario"]
if sc == "attack":
    st.error("🔴 **ARP SPOOFING ĐANG XẢY RA!** — Kali Linux đang gửi gói ARP giả mạo")
elif sc == "ramp_up":
    st.warning("⚠️ **Phát hiện traffic bất thường** — Có thể đang leo thang tấn công")
elif sc == "cool_down":
    st.warning("🟡 **Tấn công vừa dừng** — Đang xác nhận lại trạng thái mạng")
else:
    st.success("✅ **Mạng bình thường** — Không có ARP Spoofing")

# ══════════════════════════════════════════════
# ROW 1: METRICS
# ══════════════════════════════════════════════
now        = datetime.now()
total_win  = len(df)
total_alert= int(df["final_verdict"].sum()) if not df.empty else 0
last_60    = df[df["datetime"] >= now - timedelta(seconds=60)] if not df.empty else pd.DataFrame()
alerts_60  = int(last_60["final_verdict"].sum()) if not last_60.empty else 0

tp = int(((df["final_verdict"]==1)&(df["ground_truth"]==1)).sum()) if not df.empty else 0
fp = int(((df["final_verdict"]==1)&(df["ground_truth"]==0)).sum()) if not df.empty else 0
fn = int(((df["final_verdict"]==0)&(df["ground_truth"]==1)).sum()) if not df.empty else 0
precision = tp / max(tp+fp, 1)
recall    = tp / max(tp+fn, 1)

votes_now = current_window["votes"]

st.subheader("📊 Tổng quan real-time")
c1,c2,c3,c4,c5,c6 = st.columns(6)
with c1:
    icon = "🚨" if alerts_60 else "✅"
    st.metric(f"{icon} Alerts (60s)", alerts_60)
with c2:
    st.metric("🪟 Windows", total_win)
with c3:
    st.metric("⚠️ Tổng Alerts", total_alert)
with c4:
    st.metric("🗳️ Votes (window này)", f"{votes_now}/4")
with c5:
    st.metric("🎯 Precision", f"{precision:.1%}")
with c6:
    st.metric("📡 Recall", f"{recall:.1%}")

# ══════════════════════════════════════════════
# ROW 2: WINDOW HIỆN TẠI + IP-MAC TABLE
# ══════════════════════════════════════════════
col_cur, col_ipmac = st.columns([1, 1])

with col_cur:
    st.subheader("🔍 Window hiện tại")

    ms   = current_window["model_scores"]
    feats= current_window["features"]
    verd = current_window["final_verdict"]
    lat  = current_window["latency_ms"]

    r_pred  = ms["rule_based"]["pred"];       r_sc   = ms["rule_based"]["score"]
    rf_pred = ms["random_forest"]["pred"];    rf_sc  = ms["random_forest"]["score"]
    if_pred = ms["isolation_forest"]["pred"]; if_sc  = ms["isolation_forest"]["score"]
    ae_pred = ms["autoencoder"]["pred"];      ae_sc  = ms["autoencoder"]["score"]

    if verd == 1:
        st.markdown(f"""
        <div class="alert-box">
            <h4>🔴 ATTACK DETECTED — {votes_now}/4 votes</h4>
            <p>Rule={r_sc:.3f}({'✓' if r_pred else '✗'}) &nbsp;
               RF={rf_sc:.3f}({'✓' if rf_pred else '✗'}) &nbsp;
               IF={if_sc:.3f}({'✓' if if_pred else '✗'}) &nbsp;
               AE={ae_sc:.3f}({'✓' if ae_pred else '✗'})</p>
            <p>F2(reply_rate)={feats['F2']:.3f} | F3(unsolicited)={feats['F3']} | F8(pkt/s)={feats['F8']:.1f}</p>
            <p>⏱️ Latency: {lat:.1f} ms</p>
        </div>
        """, unsafe_allow_html=True)
    else:
        st.markdown(f"""
        <div class="normal-box">
            <h4>✅ NORMAL — {votes_now}/4 votes attack</h4>
            <p>Rule={r_sc:.3f}({'✓' if r_pred else '✗'}) &nbsp;
               RF={rf_sc:.3f}({'✓' if rf_pred else '✗'}) &nbsp;
               IF={if_sc:.3f}({'✓' if if_pred else '✗'}) &nbsp;
               AE={ae_sc:.3f}({'✓' if ae_pred else '✗'})</p>
            <p>F2(reply_rate)={feats['F2']:.3f} | F3(unsolicited)={feats['F3']} | F8(pkt/s)={feats['F8']:.1f}</p>
            <p>⏱️ Latency: {lat:.1f} ms</p>
        </div>
        """, unsafe_allow_html=True)

    # Pipeline steps visual
    st.markdown("**Pipeline (10s window):**")
    steps = [
        ("Sniffer", f"Thu {int(feats['F8']*10)} gói ARP"),
        ("Updater", f"IP={GATEWAY_IP} → {len(st.session_state['ipmac'][0]['Tất cả MACs'].split(','))} MACs"),
        ("Classifier", f"Ensemble → {'ATTACK' if verd else 'NORMAL'}"),
    ]
    for name, detail in steps:
        st.markdown(f'<div class="step-box">🔹 <b>{name}</b>: {detail}</div>',
                    unsafe_allow_html=True)

with col_ipmac:
    st.subheader("📋 IP–MAC Table")
    ipmac = st.session_state["ipmac"]
    df_ipmac = pd.DataFrame(ipmac)

    def _style_ipmac(row):
        s = str(row.get("Trạng thái", ""))
        if "ATTACK"     in s: return ["background-color:#f8d7da"]*len(row)
        if "SUSPICIOUS" in s: return ["background-color:#fff3cd"]*len(row)
        return [""] * len(row)

    try:
        st.dataframe(df_ipmac.style.apply(_style_ipmac, axis=1),
                     use_container_width=True, hide_index=True, height=200)
    except Exception:
        st.dataframe(df_ipmac, use_container_width=True,
                     hide_index=True, height=200)

    attack_n = sum(1 for r in ipmac if "ATTACK" in r["Trạng thái"])
    if attack_n:
        st.error(f"🔴 {attack_n} IP đang bị ARP Spoofing!")
    else:
        st.success("✅ Tất cả IP–MAC bình thường")

    st.markdown("---")
    st.markdown("**Giải thích features:**")
    feat_desc = {
        "F1":"mac_change — số lần đổi MAC",
        "F2":"reply_rate — tỉ lệ ARP Reply (>0.7 → nghi ngờ)",
        "F3":"unsolicited — Reply không có Request",
        "F4":"ip_mac_ratio",
        "F5":"gratuitous — gói tự quảng bá",
        "F6":"entropy MAC",
        "F7":"new_ip_count",
        "F8":"pkt_rate (gói/s)",
    }
    for k, v in feat_desc.items():
        val = feats.get(k, 0)
        st.caption(f"`{k}={val}` — {v}")


# ══════════════════════════════════════════════
# ROW 3: MODEL SCORES TIMELINE
# ══════════════════════════════════════════════
st.subheader("📈 Model Scores theo thời gian (real-time)")

if len(df) > 1:
    times = df["datetime"].tolist()

    def _get(r, model):
        ms = r.get("model_scores", {})
        if isinstance(ms, dict):
            return ms.get(model, {}).get("score", 0) if isinstance(ms.get(model), dict) else 0
        return 0

    recs  = df.to_dict("records")
    r_s   = [_get(r, "rule_based")       for r in recs]
    rf_s  = [_get(r, "random_forest")    for r in recs]
    if_s  = [_get(r, "isolation_forest") for r in recs]
    ae_s  = [_get(r, "autoencoder")      for r in recs]
    verd  = df["final_verdict"].tolist()

    fig = make_subplots(rows=2, cols=1, shared_xaxes=True,
                        vertical_spacing=0.08,
                        subplot_titles=("Model Scores (0→1)", "Final Verdict"))

    for scores, name, color in [
        (r_s,  "Rule-Based",       "#e74c3c"),
        (rf_s, "Random Forest",    "#2ecc71"),
        (if_s, "Isolation Forest", "#3498db"),
        (ae_s, "Autoencoder",      "#9b59b6"),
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
    fig.update_yaxes(range=[0, 1.1], row=1, col=1)
    fig.update_yaxes(range=[0, 1.5], row=2, col=1)
    st.plotly_chart(fig, use_container_width=True)


# ══════════════════════════════════════════════
# ROW 4: FEATURE BARS + ALERT LOG
# ══════════════════════════════════════════════
col_feat, col_log = st.columns([1, 1])

with col_feat:
    st.subheader("🔬 Features (window hiện tại)")
    feat_names = ["F1","F2","F3","F4","F5","F6","F7","F8"]
    feat_vals  = [feats.get(f, 0) for f in feat_names]
    color = "#e74c3c" if verd else "#2ecc71"

    # Normalize F3,F8 về 0-1 để so sánh
    norm_vals = []
    norms = {"F1":5,"F2":1,"F3":100,"F4":2,"F5":1,"F6":1,"F7":10,"F8":50}
    for f, v in zip(feat_names, feat_vals):
        norm_vals.append(min(1.0, v / norms[f]))

    fig2 = go.Figure()
    fig2.add_trace(go.Bar(
        x=feat_names, y=feat_vals,
        marker_color=color, opacity=0.8,
        text=[f"{v:.3f}" for v in feat_vals],
        textposition="outside"
    ))
    fig2.update_layout(
        height=260,
        title=f"{'🔴 ATTACK' if verd else '🟢 Normal'} — Giá trị thô",
        plot_bgcolor="white", paper_bgcolor="white",
        margin=dict(l=10,r=10,t=40,b=10), showlegend=False,
    )
    st.plotly_chart(fig2, use_container_width=True)

with col_log:
    st.subheader("📋 Alert Log gần đây")
    alerts_df = df[df["final_verdict"]==1].tail(6) if not df.empty else pd.DataFrame()
    if alerts_df.empty:
        st.info("Chưa có alert nào — Nhấn '⚔️ Bắt đầu Tấn công' để demo")
    else:
        for _, row in alerts_df.iloc[::-1].iterrows():
            dt_str = row["datetime"].strftime("%H:%M:%S") \
                     if hasattr(row["datetime"], "strftime") else str(row["datetime"])[:19]
            ms_r = row.get("model_scores", {})
            v    = int(row.get("votes", 0))
            st.markdown(f"""
            <div class="alert-box">
                <h4>🔴 ATTACK [{dt_str}] — {v}/4 votes</h4>
                <p>⏱️ Latency: {row.get('latency_ms', 0):.1f} ms</p>
            </div>
            """, unsafe_allow_html=True)


# ══════════════════════════════════════════════
# ROW 5: MODEL PERFORMANCE (từ evaluation thật)
# ══════════════════════════════════════════════
st.subheader("🏆 Model Performance (đánh giá trên dataset thật)")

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
        is_best = s == s.max()
    elif s.name in ("FAR","Latency(ms)"):
        is_best = s == s.min()
    else:
        return [""]*len(s)
    return ["background-color:#d4edda;font-weight:bold" if b else "" for b in is_best]

fmt = {"Precision":"{:.3f}","Recall":"{:.3f}","F1-Score":"{:.3f}",
       "FAR":"{:.3f}","AUC":"{:.3f}","Latency(ms)":"{:.1f}"}
try:
    st.dataframe(perf.style.apply(_hl).format(fmt),
                 use_container_width=True, hide_index=True, height=220)
except Exception:
    for col, f in fmt.items():
        perf[col] = perf[col].map(f.format)
    st.dataframe(perf, use_container_width=True, hide_index=True, height=220)

st.caption("💡 Random Forest: F1=0.994 cao nhất | Rule-Based: Latency=11.8ms nhanh nhất")


# ══════════════════════════════════════════════
# AUTO REFRESH
# ══════════════════════════════════════════════
time.sleep(refresh_speed)
st.rerun()
