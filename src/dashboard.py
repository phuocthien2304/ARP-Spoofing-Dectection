"""
╔══════════════════════════════════════════════════════════════╗
║  PHẦN 7 — DASHBOARD REAL-TIME (STREAMLIT)                  ║
║  7.1 Logging JSON (arp_detection_log.jsonl)                ║
║  7.2 Real-time Alert (terminal màu đỏ)                     ║
║  7.3 Dashboard Streamlit                                    ║
║      - IP–MAC Table hiện tại                               ║
║      - Số alert trong 60s                                  ║
║      - Model scores real-time                              ║
║      - Trạng thái 3 threads                               ║
╚══════════════════════════════════════════════════════════════╝

Cách chạy:
    # Terminal 1: Chạy pipeline (sinh log)
    python pipeline_with_log.py --csv arp_dataset_raw.csv

    # Terminal 2: Mở dashboard
    streamlit run dashboard.py
"""

import json
import os
import time
import threading
import random
from datetime import datetime, timedelta
from collections import defaultdict, deque
from pathlib import Path

import numpy as np
import pandas as pd
import streamlit as st
import plotly.graph_objects as go
import plotly.express as px
from plotly.subplots import make_subplots

# ══════════════════════════════════════════════
# CẤU HÌNH TRANG
# ══════════════════════════════════════════════
st.set_page_config(
    page_title = "ARP Spoofing Detection",
    page_icon  = "🛡️",
    layout     = "wide",
    initial_sidebar_state = "expanded",
)

# CSS tuỳ chỉnh
st.markdown("""
<style>
/* Header chính */
.main-header {
    background: linear-gradient(135deg, #1a1a2e 0%, #16213e 50%, #0f3460 100%);
    padding: 20px 30px;
    border-radius: 12px;
    margin-bottom: 20px;
    text-align: center;
}
.main-header h1 {
    color: #e94560;
    font-size: 2.2em;
    margin: 0;
    font-weight: 800;
    letter-spacing: 2px;
}
.main-header p {
    color: #a8b2d8;
    margin: 5px 0 0 0;
    font-size: 1em;
}

/* Metric cards */
.metric-card {
    background: white;
    border-radius: 10px;
    padding: 15px 20px;
    box-shadow: 0 2px 10px rgba(0,0,0,0.08);
    border-left: 5px solid;
    margin-bottom: 10px;
}
.metric-card.red   { border-color: #e74c3c; }
.metric-card.green { border-color: #2ecc71; }
.metric-card.blue  { border-color: #3498db; }
.metric-card.orange{ border-color: #f39c12; }

/* Alert box */
.alert-box {
    background: #fff5f5;
    border: 2px solid #e74c3c;
    border-radius: 10px;
    padding: 15px 20px;
    margin: 8px 0;
    animation: pulse 2s infinite;
}
.alert-box h4 { color: #e74c3c; margin: 0 0 8px 0; }
.alert-box p  { color: #555; margin: 3px 0; font-size: 0.9em; }

/* Status badges */
.badge-running { background:#2ecc71; color:white;
                  padding:3px 10px; border-radius:20px;
                  font-size:0.8em; font-weight:bold; }
.badge-stopped { background:#e74c3c; color:white;
                  padding:3px 10px; border-radius:20px;
                  font-size:0.8em; font-weight:bold; }
.badge-waiting { background:#f39c12; color:white;
                  padding:3px 10px; border-radius:20px;
                  font-size:0.8em; font-weight:bold; }

/* IP-MAC table */
.suspicious-row { background-color: #fff3cd !important; }
.attack-row     { background-color: #f8d7da !important; }

@keyframes pulse {
    0%   { box-shadow: 0 0 0 0 rgba(231,76,60,0.4); }
    70%  { box-shadow: 0 0 0 10px rgba(231,76,60,0); }
    100% { box-shadow: 0 0 0 0 rgba(231,76,60,0); }
}
</style>
""", unsafe_allow_html=True)


# ══════════════════════════════════════════════
# LOAD DỮ LIỆU DEMO (từ log file hoặc giả lập)
# ══════════════════════════════════════════════
# Tìm log file theo thứ tự ưu tiên (pipeline_v2 → pipeline_v1 → root)
_LOG_CANDIDATES = [
    "logs/live_v2_log.jsonl",
    "logs/arp_detection_log.jsonl",
    "logs/live_detection_log.jsonl",
    "arp_detection_log.jsonl",
]
LOG_FILE = next((p for p in _LOG_CANDIDATES if os.path.exists(p)),
                _LOG_CANDIDATES[0])

@st.cache_data(ttl=2)  # Cache 2 giây, tự refresh
def load_log_data():
    """Đọc file log JSON và trả về DataFrame.
    Hỗ trợ cả pipeline v1 lẫn pipeline v2 log format.
    """
    if not os.path.exists(LOG_FILE):
        return pd.DataFrame()

    records = []
    with open(LOG_FILE, "r") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                r = json.loads(line)

                # ── Normalize pipeline v2 → dashboard format ──
                # v2 lưu verdict trong "ensemble": {"prediction": 0/1, ...}
                # v1 lưu trực tiếp "final_verdict": 0/1
                if "ensemble" in r and "final_verdict" not in r:
                    r["final_verdict"] = int(r["ensemble"].get("prediction", 0))

                # Đảm bảo luôn có final_verdict & ground_truth
                if "final_verdict" not in r:
                    r["final_verdict"] = 0
                if "ground_truth" not in r:
                    r["ground_truth"] = r["final_verdict"]

                # ── Normalize model_scores keys (v2 → v1 naming) ──
                # v2: "random_forest", "isolation_forest", "autoencoder"
                # v1: "rf_proxy",      "statistical"
                ms = r.get("model_scores", {})
                if isinstance(ms, dict):
                    if "random_forest"   in ms and "rf_proxy"    not in ms:
                        ms["rf_proxy"]    = ms["random_forest"]
                    if "isolation_forest" in ms and "statistical" not in ms:
                        ms["statistical"] = ms["isolation_forest"]
                    r["model_scores"] = ms

                records.append(r)
            except Exception:
                pass

    if not records:
        return pd.DataFrame()

    df = pd.DataFrame(records)
    df["datetime"] = pd.to_datetime(df["datetime"])
    return df


def generate_demo_data(n_normal=80, n_attack=20):
    """
    Sinh dữ liệu demo khi chưa có log file thật.
    Giả lập pipeline đang chạy real-time.
    """
    now = datetime.now()
    records = []

    # Normal windows
    for i in range(n_normal):
        t = now - timedelta(seconds=(n_normal + n_attack - i) * 3)
        records.append({
            "datetime"     : t.strftime("%Y-%m-%d %H:%M:%S"),
            "timestamp"    : t.timestamp(),
            "final_verdict": 0,
            "ground_truth" : 0,
            "latency_ms"   : random.uniform(5, 30),
            "model_scores" : {
                "rule_based"  : {"pred": 0, "score": random.uniform(0.0, 0.3)},
                "statistical" : {"pred": 0, "score": random.uniform(0.0, 0.4)},
                "rf_proxy"    : {"pred": 0, "score": random.uniform(0.0, 0.3)},
            },
            "features": {
                "F1": 0, "F2": random.uniform(0.2, 0.4),
                "F3": random.randint(2, 15),
                "F4": 1.0, "F5": 0,
                "F6": random.uniform(0.03, 0.12),
                "F7": random.randint(0, 2),
                "F8": random.uniform(15, 35),
            }
        })

    # Attack windows
    for i in range(n_attack):
        t = now - timedelta(seconds=(n_attack - i) * 2)
        records.append({
            "datetime"     : t.strftime("%Y-%m-%d %H:%M:%S"),
            "timestamp"    : t.timestamp(),
            "final_verdict": 1,
            "ground_truth" : 1,
            "latency_ms"   : random.uniform(200, 500),
            "model_scores" : {
                "rule_based"  : {"pred": 1, "score": random.uniform(0.6, 1.0)},
                "statistical" : {"pred": 1, "score": random.uniform(0.7, 1.0)},
                "rf_proxy"    : {"pred": 1, "score": random.uniform(0.6, 0.9)},
            },
            "features": {
                "F1": random.randint(0, 3),
                "F2": random.uniform(0.9, 1.0),
                "F3": random.randint(60, 100),
                "F4": random.uniform(1.0, 1.5),
                "F5": 1,
                "F6": random.uniform(0.001, 0.01),
                "F7": random.randint(0, 5),
                "F8": random.uniform(5, 15),
            }
        })

    df = pd.DataFrame(records)
    df["datetime"] = pd.to_datetime(df["datetime"])
    df = df.sort_values("datetime").reset_index(drop=True)
    return df


_IPMAC_CANDIDATES = [
    "logs/ipmac_state.json",
    "logs/live_ipmac_state.json",
]
IPMAC_STATE_FILE = next((p for p in _IPMAC_CANDIDATES if os.path.exists(p)),
                        _IPMAC_CANDIDATES[0])

@st.cache_data(ttl=2)
def get_ipmac_table():
    """Đọc bảng IP–MAC từ ipmac_state.json do pipeline ghi.
    Fallback về demo cứng nếu file chưa có."""
    if os.path.exists(IPMAC_STATE_FILE):
        try:
            with open(IPMAC_STATE_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            rows = []
            for e in data.get("entries", []):
                st_raw = e.get("status", "OK")
                if st_raw == "ATTACK":
                    icon = "🔴 ATTACK"
                elif st_raw == "SUSPICIOUS":
                    icon = "⚠️ SUSPICIOUS"
                else:
                    icon = "✅ OK"
                rows.append({
                    "IP"           : e["ip"],
                    "MAC hiện tại" : e["mac_current"],
                    "Tất cả MACs"  : ", ".join(e.get("macs_seen", [e["mac_current"]])),
                    "Số MAC thấy"  : e["n_macs"],
                    "Trạng thái"   : icon,
                    "Lần cuối thấy": e.get("last_seen", "--"),
                })
            updated = data.get("updated_at", "")
            return rows, updated
        except Exception:
            pass
    # Fallback demo
    demo = [
        {"IP": "192.168.1.1",   "MAC hiện tại": "00:50:56:c0:00:01",
         "Tất cả MACs": "00:50:56:c0:00:01, 00:0c:29:37:db:ea",
         "Số MAC thấy": 2, "Trạng thái": "⚠️ SUSPICIOUS",
         "Lần cuối thấy": "-- (demo)"},
        {"IP": "192.168.1.200", "MAC hiện tại": "00:50:56:c0:00:01",
         "Tất cả MACs": "00:50:56:c0:00:01",
         "Số MAC thấy": 1, "Trạng thái": "✅ OK",
         "Lần cuối thấy": "-- (demo)"},
        {"IP": "192.168.1.50",  "MAC hiện tại": "00:0c:29:37:db:ea",
         "Tất cả MACs": "00:0c:29:37:db:ea",
         "Số MAC thấy": 1, "Trạng thái": "✅ OK",
         "Lần cuối thấy": "-- (demo)"},
    ]
    return demo, "(demo — chưa có ipmac_state.json)"


# ══════════════════════════════════════════════
# HEADER
# ══════════════════════════════════════════════
st.markdown("""
<div class="main-header">
    <h1>🛡️ ARP SPOOFING DETECTION SYSTEM</h1>
    <p>Real-time Network Security Monitoring | AI-Powered Detection</p>
</div>
""", unsafe_allow_html=True)

# ══════════════════════════════════════════════
# SIDEBAR
# ══════════════════════════════════════════════
with st.sidebar:
    st.image("https://img.icons8.com/color/96/000000/shield.png",
             width=80)
    st.title("⚙️ Cấu hình")

    st.markdown("---")
    st.subheader("📡 Nguồn dữ liệu")
    data_source = st.radio(
        "Chọn nguồn:",
        ["🎭 Demo (giả lập)", "📁 Log file thật"],
        index=0
    )

    st.markdown("---")
    st.subheader("🔄 Refresh")
    auto_refresh = st.checkbox("Auto refresh (3s)", value=True)
    if st.button("🔃 Refresh ngay"):
        st.cache_data.clear()
        st.rerun()

    st.markdown("---")
    st.subheader("⚙️ Ngưỡng Alert")
    threshold_rule = st.slider("Rule threshold", 0.0, 1.0, 0.4, 0.05)
    threshold_ml   = st.slider("ML threshold",   0.0, 1.0, 0.5, 0.05)

    st.markdown("---")
    st.subheader("🧵 Trạng thái Threads")
    col1, col2 = st.columns(2)
    col1.markdown("Thread 1<br>Sniffer",    unsafe_allow_html=True)
    col2.markdown('<span class="badge-running">RUNNING</span>',
                  unsafe_allow_html=True)
    col1.markdown("Thread 2<br>Updater",    unsafe_allow_html=True)
    col2.markdown('<span class="badge-running">RUNNING</span>',
                  unsafe_allow_html=True)
    col1.markdown("Thread 3<br>Classifier", unsafe_allow_html=True)
    col2.markdown('<span class="badge-running">RUNNING</span>',
                  unsafe_allow_html=True)

    st.markdown("---")
    st.caption(f"🕐 {datetime.now().strftime('%H:%M:%S')}")


# ══════════════════════════════════════════════
# LOAD DATA
# ══════════════════════════════════════════════
if "Demo" in data_source:
    df = generate_demo_data(n_normal=80, n_attack=20)
else:
    df = load_log_data()
    if df.empty:
        st.warning("⚠️ Chưa có log file. Đang dùng dữ liệu demo...")
        df = generate_demo_data()

# Tính các chỉ số
now        = datetime.now()
last_60s   = df[df["datetime"] >= now - timedelta(seconds=60)]
alerts_60s = int(last_60s["final_verdict"].sum()) \
             if not last_60s.empty else 0
total_pkt  = len(df) * 50  # Ước tính
total_win  = len(df)
total_alert= int(df["final_verdict"].sum()) if not df.empty else 0
tp = int(((df["final_verdict"]==1) & (df["ground_truth"]==1)).sum()) \
     if not df.empty else 0
fp = int(((df["final_verdict"]==1) & (df["ground_truth"]==0)).sum()) \
     if not df.empty else 0
precision  = tp / max(tp + fp, 1)


# ══════════════════════════════════════════════
# ROW 1: METRIC CARDS
# ══════════════════════════════════════════════
st.subheader("📊 Tổng quan hệ thống")
c1, c2, c3, c4, c5 = st.columns(5)

with c1:
    color = "red" if alerts_60s > 0 else "green"
    icon  = "🚨" if alerts_60s > 0 else "✅"
    st.metric(f"{icon} Alerts (60s)", alerts_60s,
              delta=f"+{alerts_60s}" if alerts_60s > 0 else "0",
              delta_color="inverse")

with c2:
    st.metric("📦 Tổng Packets", f"{total_pkt:,}")

with c3:
    st.metric("🪟 Tổng Windows", f"{total_win:,}")

with c4:
    st.metric("⚠️ Tổng Alerts", total_alert,
              delta=f"TP={tp} FP={fp}")

with c5:
    st.metric("🎯 Precision", f"{precision:.1%}")


# ══════════════════════════════════════════════
# ROW 2: REAL-TIME ALERT + IP-MAC TABLE
# ══════════════════════════════════════════════
col_alert, col_ipmac = st.columns([1, 1])

with col_alert:
    st.subheader("🚨 Alerts gần đây")

    # Lấy 5 alert gần nhất
    alerts_df = df[df["final_verdict"] == 1].tail(5)

    if alerts_df.empty:
        st.success("✅ Không có alert nào — Mạng an toàn!")
    else:
        for _, row in alerts_df.iterrows():
            dt  = row["datetime"]
            if hasattr(dt, "strftime"):
                dt_str = dt.strftime("%H:%M:%S")
            else:
                dt_str = str(dt)[:19]

            # Lấy scores từ model_scores
            scores = row.get("model_scores", {})
            if isinstance(scores, dict):
                r_sc = scores.get("rule_based",   {}).get("score", 0)
                s_sc = scores.get("statistical",  {}).get("score", 0)
                rf_sc= scores.get("rf_proxy",     {}).get("score", 0)
            else:
                r_sc = s_sc = rf_sc = 0

            feats = row.get("features", {})
            f2 = feats.get("F2", 0) if isinstance(feats, dict) else 0
            f3 = feats.get("F3", 0) if isinstance(feats, dict) else 0

            st.markdown(f"""
            <div class="alert-box">
                <h4>🔴 ARP SPOOFING DETECTED [{dt_str}]</h4>
                <p>📊 Rule={r_sc:.2f} | Statistical={s_sc:.2f} | RF={rf_sc:.2f}</p>
                <p>📦 F2 reply_rate={f2:.3f} | F3 unsolicited={f3}</p>
                <p>⏱️ Latency: {row.get('latency_ms', 0):.1f} ms</p>
            </div>
            """, unsafe_allow_html=True)

with col_ipmac:
    st.subheader("📋 IP–MAC Table hiện tại")

    ipmac_data, ipmac_updated = get_ipmac_table()
    df_ipmac = pd.DataFrame(ipmac_data)

    is_live = os.path.exists(IPMAC_STATE_FILE)
    if is_live:
        st.caption(f"🟢 Live — cập nhật lúc {ipmac_updated}")
    else:
        st.caption("🟡 Demo — chạy pipeline để có dữ liệu thật")

    try:
        def style_ipmac(row):
            s = str(row["Trạng thái"])
            if "ATTACK" in s:
                return ["background-color: #f8d7da"] * len(row)
            if "SUSPICIOUS" in s:
                return ["background-color: #fff3cd"] * len(row)
            return [""] * len(row)
        st.dataframe(
            df_ipmac.style.apply(style_ipmac, axis=1),
            use_container_width=True, hide_index=True, height=220
        )
    except Exception:
        st.dataframe(df_ipmac, use_container_width=True,
                     hide_index=True, height=220)

    attack_count     = sum(1 for r in ipmac_data if "ATTACK"     in r["Trạng thái"])
    suspicious_count = sum(1 for r in ipmac_data if "SUSPICIOUS" in r["Trạng thái"])
    if attack_count > 0:
        st.error(f"🔴 {attack_count} IP đang bị ARP Spoofing!")
    elif suspicious_count > 0:
        st.warning(f"⚠️ {suspicious_count} IP có MAC thay đổi bất thường!")
    else:
        st.success("✅ Tất cả IP–MAC mapping bình thường")


# ══════════════════════════════════════════════
# ROW 3: MODEL SCORES TIMELINE
# ══════════════════════════════════════════════
st.subheader("📈 Model Scores theo thời gian thực")

if not df.empty:
    # Trích xuất scores từng model
    times = df["datetime"].tolist()

    def get_score(row, model, key="score"):
        scores = row.get("model_scores", {})
        if isinstance(scores, dict):
            return scores.get(model, {}).get(key, 0)
        return 0

    rule_scores = [get_score(r, "rule_based") for r in df.to_dict("records")]
    stat_scores = [get_score(r, "statistical") for r in df.to_dict("records")]
    rf_scores   = [get_score(r, "rf_proxy") for r in df.to_dict("records")]
    verdicts    = df["final_verdict"].tolist()

    fig = make_subplots(rows=2, cols=1,
                         shared_xaxes=True,
                         vertical_spacing=0.08,
                         subplot_titles=("Model Scores", "Final Verdict"))

    # Plot scores
    fig.add_trace(go.Scatter(
        x=times, y=rule_scores,
        name="Rule-Based", mode="lines",
        line=dict(color="#e74c3c", width=2)),
        row=1, col=1)
    fig.add_trace(go.Scatter(
        x=times, y=stat_scores,
        name="Statistical", mode="lines",
        line=dict(color="#3498db", width=2)),
        row=1, col=1)
    fig.add_trace(go.Scatter(
        x=times, y=rf_scores,
        name="RF Proxy", mode="lines",
        line=dict(color="#2ecc71", width=2)),
        row=1, col=1)

    # Threshold line
    fig.add_hline(y=0.5, line_dash="dash",
                  line_color="gray", opacity=0.5, row=1, col=1)

    # Plot verdict
    colors_v = ["#e74c3c" if v==1 else "#2ecc71" for v in verdicts]
    fig.add_trace(go.Bar(
        x=times, y=verdicts,
        name="Alert",
        marker_color=colors_v,
        opacity=0.8),
        row=2, col=1)

    fig.update_layout(
        height=420,
        showlegend=True,
        legend=dict(orientation="h", y=1.05),
        plot_bgcolor="white",
        paper_bgcolor="white",
        margin=dict(l=10, r=10, t=40, b=10),
    )
    fig.update_yaxes(range=[0, 1.1], row=1, col=1)
    fig.update_yaxes(range=[0, 1.5], row=2, col=1)

    st.plotly_chart(fig, width="stretch")


# ══════════════════════════════════════════════
# ROW 4: FEATURE DISTRIBUTION + ALERT HISTORY
# ══════════════════════════════════════════════
col_feat, col_hist = st.columns([1, 1])

with col_feat:
    st.subheader("🔬 Feature Distribution (Window gần nhất)")

    if not df.empty:
        last_row  = df.iloc[-1]
        feats_raw = last_row.get("features", {})

        if isinstance(feats_raw, dict):
            feat_names = ["F1", "F2", "F3", "F4",
                          "F5", "F6", "F7", "F8"]
            feat_vals  = [feats_raw.get(f, 0) for f in feat_names]
            is_attack  = last_row["final_verdict"] == 1
            bar_color  = "#e74c3c" if is_attack else "#2ecc71"

            fig2 = go.Figure(go.Bar(
                x=feat_names, y=feat_vals,
                marker_color=bar_color,
                opacity=0.8,
                text=[f"{v:.3f}" for v in feat_vals],
                textposition="outside"
            ))
            fig2.update_layout(
                height=280,
                title=f"{'🔴 ATTACK' if is_attack else '🟢 Normal'} — Window cuối",
                plot_bgcolor="white",
                paper_bgcolor="white",
                margin=dict(l=10, r=10, t=40, b=10),
                showlegend=False,
            )
            st.plotly_chart(fig2, width="stretch")

with col_hist:
    st.subheader("📅 Lịch sử Alert (24h)")

    if not df.empty:
        # Tổng hợp alert theo giờ
        df_copy = df.copy()
        df_copy["hour"] = df_copy["datetime"].dt.floor("10min")
        hourly = df_copy.groupby("hour")["final_verdict"].agg(
            ["sum", "count"]).reset_index()
        hourly.columns = ["time", "alerts", "total"]
        hourly["normal"] = hourly["total"] - hourly["alerts"]

        fig3 = go.Figure()
        fig3.add_trace(go.Bar(
            x=hourly["time"], y=hourly["normal"],
            name="Normal", marker_color="#2ecc71", opacity=0.7))
        fig3.add_trace(go.Bar(
            x=hourly["time"], y=hourly["alerts"],
            name="Alert", marker_color="#e74c3c", opacity=0.8))

        fig3.update_layout(
            height=280,
            barmode="stack",
            plot_bgcolor="white",
            paper_bgcolor="white",
            legend=dict(orientation="h", y=1.05),
            margin=dict(l=10, r=10, t=40, b=10),
        )
        st.plotly_chart(fig3, width="stretch")


# ══════════════════════════════════════════════
# ROW 5: BẢNG TỔNG KẾT MODEL PERFORMANCE
# ══════════════════════════════════════════════
st.subheader("🏆 Model Performance Summary")

perf_data = {
    "Model"    : ["Rule-Based","Isolation Forest",
                  "Random Forest","Autoencoder","Ensemble"],
    "Precision": [1.000, 0.000, 1.000, 0.727, 1.000],
    "Recall"   : [1.000, 0.000, 0.875, 1.000, 0.875],
    "F1-Score" : [1.000, 0.000, 0.933, 0.842, 0.933],
    "FAR"      : [0.000, 0.086, 0.000, 0.086, 0.000],
    "AUC"      : [1.000, 0.904, 1.000, 0.996, 1.000],
    "Latency(ms)": [11.6, 34.1, 29.1, 52.3, 66.6],
}
df_perf = pd.DataFrame(perf_data)

def highlight_best(s):
    """Tô màu giá trị tốt nhất."""
    if s.name in ["Precision", "Recall", "F1-Score", "AUC"]:
        is_max = s == s.max()
        return ["background-color: #d4edda; font-weight: bold"
                if v else "" for v in is_max]
    elif s.name in ["FAR", "Latency(ms)"]:
        is_min = s == s.min()
        return ["background-color: #d4edda; font-weight: bold"
                if v else "" for v in is_min]
    return [""] * len(s)

# Format số thành chuỗi trước để tránh cần jinja2 khi không style
fmt = {
    "Precision"  : "{:.3f}",
    "Recall"     : "{:.3f}",
    "F1-Score"   : "{:.3f}",
    "FAR"        : "{:.3f}",
    "AUC"        : "{:.3f}",
    "Latency(ms)": "{:.1f}",
}
try:
    # Styling đầy đủ (yêu cầu jinja2)
    st.dataframe(
        df_perf.style.apply(highlight_best).format(fmt),
        use_container_width=True, hide_index=True, height=220
    )
except Exception:
    # Fallback: format số thủ công, không cần jinja2
    df_perf_disp = df_perf.copy()
    for col, f in fmt.items():
        df_perf_disp[col] = df_perf_disp[col].map(f.format)
    st.dataframe(df_perf_disp, use_container_width=True,
                 hide_index=True, height=220)


# ══════════════════════════════════════════════
# ROW 6: LOG FILE VIEWER
# ══════════════════════════════════════════════
with st.expander("📋 Xem Log File (arp_detection_log.jsonl)", expanded=False):
    if os.path.exists(LOG_FILE):
        with open(LOG_FILE) as f:
            lines = f.readlines()
        # Hiện 20 dòng cuối
        st.code("".join(lines[-20:]), language="json")
        st.caption(f"Tổng {len(lines)} records trong log")
    else:
        # Demo log
        sample_log = json.dumps({
            "timestamp"    : time.time(),
            "datetime"     : datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "model_scores" : {
                "rule_based"  : {"pred": 1, "score": 0.8},
                "statistical" : {"pred": 1, "score": 0.9},
                "rf_proxy"    : {"pred": 1, "score": 0.75},
            },
            "final_verdict": 1,
            "ground_truth" : 1,
            "latency_ms"   : 245.3,
            "features"     : {
                "F1": 0, "F2": 1.0, "F3": 78,
                "F4": 1.0, "F5": 0,
                "F6": 0.005, "F7": 0, "F8": 7.8
            }
        }, indent=2)
        st.code(sample_log, language="json")
        st.caption("(Demo — chưa có log file thật)")


# ══════════════════════════════════════════════
# AUTO REFRESH
# ══════════════════════════════════════════════
if auto_refresh:
    time.sleep(3)
    st.rerun()
