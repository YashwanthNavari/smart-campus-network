import streamlit as st
import pandas as pd
import joblib
import json
import os
import random
import time
from datetime import datetime, timedelta
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import seaborn as sns

# ── Page Config ──────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="Smart Campus Network Dashboard",
    page_icon="🔐",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ── Custom CSS ────────────────────────────────────────────────────────────────
st.markdown("""
<style>
    .main { background-color: #0e1117; }
    .metric-card {
        background: #1c1f26; border-radius: 10px;
        padding: 15px 20px; text-align: center;
        border-left: 4px solid #0078d7;
    }
    .block-card  { border-left-color: #e74c3c !important; }
    .allow-card  { border-left-color: #2ecc71 !important; }
    .alert-card  { border-left-color: #f39c12 !important; }
    .trust-high   { color: #2ecc71; font-weight: bold; }
    .trust-medium { color: #f39c12; font-weight: bold; }
    .trust-low    { color: #e74c3c; font-weight: bold; }
    .stAlert > div { border-radius: 8px; }

    /* Live indicator pulse */
    @keyframes pulse {
        0%   { opacity: 1; }
        50%  { opacity: 0.3; }
        100% { opacity: 1; }
    }
    .live-dot {
        display: inline-block;
        width: 12px; height: 12px;
        background: #e74c3c;
        border-radius: 50%;
        animation: pulse 1.2s infinite;
        margin-right: 6px;
        vertical-align: middle;
    }
    .live-banner {
        background: linear-gradient(135deg, #1a1a2e, #16213e);
        border: 1px solid #e74c3c;
        border-radius: 10px;
        padding: 8px 18px;
        display: inline-flex;
        align-items: center;
        font-weight: bold;
        color: #fff;
        font-size: 14px;
        margin-bottom: 10px;
    }
    .event-card {
        background: #1c1f26;
        border-radius: 8px;
        padding: 12px 16px;
        margin-bottom: 8px;
        border-left: 4px solid #0078d7;
        font-size: 13px;
        transition: all 0.3s ease;
    }
    .event-card.allow  { border-left-color: #2ecc71; }
    .event-card.block  { border-left-color: #e74c3c; }
    .event-card.anomaly { border-left-color: #f39c12; background: #2a1f0e; }
    .event-card .event-time {
        color: #888; font-size: 11px; margin-bottom: 4px;
    }
    .event-card .event-detail {
        color: #ddd; font-size: 13px;
    }
    .event-card .event-badge {
        display: inline-block;
        padding: 2px 8px;
        border-radius: 4px;
        font-size: 11px;
        font-weight: bold;
        margin-left: 8px;
    }
    .badge-allow  { background: #1a3d2b; color: #6bffb8; }
    .badge-block  { background: #3d1a1a; color: #ff6b6b; }
    .badge-anomaly { background: #3d2e0e; color: #ffd666; }
    .threat-meter {
        background: #1c1f26;
        border-radius: 10px;
        padding: 15px 20px;
        text-align: center;
        border: 1px solid #333;
    }
</style>
""", unsafe_allow_html=True)

# ── Paths ─────────────────────────────────────────────────────────────────────
BASE = os.path.dirname(os.path.abspath(__file__))
DATA_PATH   = os.path.join(BASE, "../data/parsed_logs.csv")
MODELS_PATH = os.path.join(BASE, "../models")
PLOTS_PATH  = os.path.join(BASE, "../plots")

# ── Auto-Bootstrap Data and Models for Cloud Deployment ──────────────────────
def bootstrap_pipeline():
    # If the required data or ML models are missing, run the generation scripts.
    if not os.path.exists(DATA_PATH) or not os.path.exists(os.path.join(MODELS_PATH, "dt_model.pkl")):
        print("Bootstrapping pipeline for first run...")
        import subprocess
        import sys
        # Run scripts sequentially
        for script in ["generate_data.py", "parser_and_rules.py", "ml_models.py"]:
            print(f"Running {script}...")
            subprocess.run([sys.executable, script], cwd=BASE)

bootstrap_pipeline()

# ── Known MACs / Pools (mirrors generate_data.py) ────────────────────────────
mac_pool = [f"AA:BB:CC:DD:EE:{str(i).zfill(2)}" for i in range(1, 51)]
unknown_macs = [f"FF:FF:FF:FF:FF:{str(i).zfill(2)}" for i in range(1, 21)]
KNOWN_MACS = set([f"AA:BB:CC:DD:EE:{str(i).zfill(2)}" for i in range(1, 36)])
os_map = {
    "faculty": ["Windows", "MacOS", "Linux"],
    "student": ["Windows", "Android", "Linux"],
    "guest":   ["Unknown", "Android", "Windows"]
}

# ── Trust Score Logic ─────────────────────────────────────────────────────────
def compute_trust(role, hour, mac, os_type, login_result):
    score = 50
    score += 20 if mac in KNOWN_MACS else -30
    if os_type == "Unknown": score -= 20
    elif os_type in ["Windows","MacOS","Linux"]: score += 10
    if role == "faculty":   score += 15
    elif role == "student": score += 5
    else:                   score -= 10
    if 8 <= hour <= 18:     score += 10
    elif hour < 6 or hour >= 22: score -= 20
    score += 10 if login_result == "success" else -15
    return max(0, min(100, score))

def trust_decision(score):
    if score >= 70:   return "✅ ALLOW", "trust-high"
    elif score >= 40: return "⚠️ RESTRICT", "trust-medium"
    else:             return "🚫 BLOCK", "trust-low"

def access_rule(role, hour, mac, os_type, login_result):
    if mac not in KNOWN_MACS: return "BLOCK"
    if os_type == "Unknown":  return "BLOCK"
    if role == "faculty":     return "ALLOW"
    elif role == "student" and 7 <= hour <= 22:
        return "ALLOW" if login_result == "success" else "BLOCK"
    return "BLOCK"

def detect_anomaly(login_result, hour, mac, os_type):
    return int(
        login_result == "failure" and
        (hour < 6 or mac not in KNOWN_MACS or os_type == "Unknown")
    )

# ── Live Event Generator ─────────────────────────────────────────────────────
def generate_live_event():
    """Generate a single realistic auth event with current timestamp."""
    now = datetime.now()
    hour = now.hour

    # Weighted role selection based on time of day
    if 8 <= hour <= 18:
        role = random.choices(["faculty","student","guest"], weights=[35,50,15])[0]
    elif 6 <= hour <= 22:
        role = random.choices(["faculty","student","guest"], weights=[15,55,30])[0]
    else:
        role = random.choices(["faculty","student","guest"], weights=[5,20,75])[0]

    os_type = random.choice(os_map[role])

    # MAC address selection
    if role == "faculty":
        mac = random.choice(mac_pool[:15])
        login = random.choices(["success","failure"], weights=[90,10])[0]
    elif role == "student":
        mac = random.choice(mac_pool[15:35])
        login = random.choices(["success","failure"], weights=[70,30])[0]
    else:
        mac = random.choice(mac_pool[35:] + unknown_macs[:10])
        login = random.choices(["success","failure"], weights=[25,75])[0]

    # Inject occasional intrusion attempts (~15% of events)
    if random.random() < 0.15:
        mac = random.choice(unknown_macs[5:])
        os_type = "Unknown"
        role = "guest"
        login = "failure"

    trust = compute_trust(role, hour, mac, os_type, login)
    decision = access_rule(role, hour, mac, os_type, login)
    anomaly = detect_anomaly(login, hour, mac, os_type)

    return {
        "timestamp": now.strftime("%Y-%m-%d %H:%M:%S"),
        "mac": mac,
        "os": os_type,
        "role": role,
        "login_result": login,
        "hour": hour,
        "access_decision": decision,
        "trust_score": trust,
        "anomaly": anomaly,
        "unknown_mac": int(mac not in KNOWN_MACS),
        "_datetime": now,  # for timeline calculations
    }

# ── Load Models & Metrics (cached) ──────────────────────────────────────────
@st.cache_resource
def load_models():
    try:
        dt      = joblib.load(os.path.join(MODELS_PATH, "dt_model.pkl"))
        svm     = joblib.load(os.path.join(MODELS_PATH, "svm_model.pkl"))
        le_mac  = joblib.load(os.path.join(MODELS_PATH, "le_mac.pkl"))
        le_os   = joblib.load(os.path.join(MODELS_PATH, "le_os.pkl"))
        le_role = joblib.load(os.path.join(MODELS_PATH, "le_role.pkl"))
        le_acc  = joblib.load(os.path.join(MODELS_PATH, "le_access.pkl"))
        return dt, svm, le_mac, le_os, le_role, le_acc
    except:
        return None, None, None, None, None, None

@st.cache_data
def load_metrics():
    mpath = os.path.join(MODELS_PATH, "metrics.json")
    if os.path.exists(mpath):
        with open(mpath) as f:
            return json.load(f)
    return {"dt_accuracy": "N/A", "svm_accuracy": "N/A"}

dt_model, svm_model, le_mac, le_os, le_role, le_acc = load_models()
metrics = load_metrics()

# ── Session State Initialization ─────────────────────────────────────────────
if "live_logs" not in st.session_state:
    # Load historical data as the base
    if os.path.exists(DATA_PATH):
        hist = pd.read_csv(DATA_PATH)
        # Convert historical timestamps to full datetime format (today's date)
        today = datetime.now().strftime("%Y-%m-%d")
        hist["timestamp"] = hist["timestamp"].apply(
            lambda t: f"{today} {t}:00" if len(str(t)) <= 5 else str(t)
        )
        records = hist.to_dict("records")
        # Add _datetime for timeline
        for r in records:
            try:
                r["_datetime"] = datetime.strptime(r["timestamp"], "%Y-%m-%d %H:%M:%S")
            except:
                r["_datetime"] = datetime.now() - timedelta(minutes=random.randint(5, 120))
    else:
        records = []
    st.session_state.live_logs = records
    st.session_state.session_start = datetime.now()
    st.session_state.events_this_session = 0

if "live_mode" not in st.session_state:
    st.session_state.live_mode = True

if "refresh_rate" not in st.session_state:
    st.session_state.refresh_rate = 3

# ── Generate New Event If Live ───────────────────────────────────────────────
if st.session_state.live_mode:
    new_event = generate_live_event()
    st.session_state.live_logs.append(new_event)
    st.session_state.events_this_session += 1

# Build DataFrame from session state
df = pd.DataFrame(st.session_state.live_logs)

# ── Sidebar ───────────────────────────────────────────────────────────────────
with st.sidebar:
    st.markdown("## 🔐 Control Panel")
    st.markdown("---")

    # Live monitoring toggle
    st.markdown("### ⚡ Monitoring")
    live_on = st.toggle("Real-Time Monitoring", value=st.session_state.live_mode, key="live_toggle")
    st.session_state.live_mode = live_on

    if live_on:
        st.markdown('<div class="live-banner"><span class="live-dot"></span> LIVE MONITORING ACTIVE</div>', unsafe_allow_html=True)
        rate = st.select_slider(
            "Refresh Interval",
            options=[2, 3, 5, 8],
            value=st.session_state.refresh_rate,
            format_func=lambda x: f"{x}s"
        )
        st.session_state.refresh_rate = rate
    else:
        st.info("⏸️ Monitoring Paused")

    st.markdown("---")

    # Session stats
    elapsed = datetime.now() - st.session_state.session_start
    elapsed_str = f"{int(elapsed.total_seconds() // 60)}m {int(elapsed.total_seconds() % 60)}s"
    st.markdown("### 📊 Session Stats")
    st.markdown(f"**Uptime:** {elapsed_str}")
    st.markdown(f"**Live Events:** {st.session_state.events_this_session}")
    st.markdown(f"**Total Records:** {len(df)}")

    st.markdown("---")

    if metrics["dt_accuracy"] != "N/A":
        st.markdown("### 🤖 Model Performance")
        st.metric("Decision Tree Accuracy", f"{metrics['dt_accuracy']}%")
        st.metric("SVM Accuracy",           f"{metrics['svm_accuracy']}%")

    st.markdown("---")
    st.markdown("### 📋 Access Policy")
    st.markdown("""
    | Role | Hours | Decision |
    |------|-------|---------|
    | Faculty | Anytime | ALLOW |
    | Student | 07–22 | ALLOW |
    | Guest | — | BLOCK |
    | Unknown | — | BLOCK |
    """)
    st.markdown("---")
    st.caption("Smart Campus Network v2.0\nWoxsen University · CN PBL 2026")

# ── Header ─────────────────────────────────────────────────────────────────────
header_col1, header_col2 = st.columns([3, 1])
with header_col1:
    st.markdown("# 🔐 Smart Campus Network Dashboard")
    st.markdown("**Real-Time Access Control & Intrusion Detection System** | Zero Trust Architecture")
with header_col2:
    if st.session_state.live_mode:
        st.markdown(
            '<div class="live-banner" style="float:right; margin-top:20px;">'
            '<span class="live-dot"></span> LIVE &nbsp;|&nbsp; '
            f'{datetime.now().strftime("%H:%M:%S")}</div>',
            unsafe_allow_html=True
        )

st.markdown("---")

if df is not None and len(df) > 0:
    # ── Threat Level Calculation ──────────────────────────────────────────────
    recent_events = [e for e in st.session_state.live_logs
                     if isinstance(e.get("_datetime"), datetime)
                     and (datetime.now() - e["_datetime"]).total_seconds() < 120]
    recent_anomalies = sum(1 for e in recent_events if e.get("anomaly", 0) == 1)
    recent_count = max(len(recent_events), 1)
    threat_pct = (recent_anomalies / recent_count) * 100

    if threat_pct > 40:
        threat_level, threat_color, threat_icon = "CRITICAL", "#e74c3c", "🔴"
    elif threat_pct > 20:
        threat_level, threat_color, threat_icon = "ELEVATED", "#f39c12", "🟡"
    else:
        threat_level, threat_color, threat_icon = "NORMAL", "#2ecc71", "🟢"

    # ── Top Metrics ────────────────────────────────────────────────────────────
    st.markdown("### 📊 Network Traffic Overview")
    c1, c2, c3, c4, c5, c6 = st.columns(6)
    c1.metric("Total Events", len(df))
    c2.metric("✅ Successful", len(df[df["login_result"]=="success"]))
    c3.metric("❌ Blocked", len(df[df["login_result"]=="failure"]))
    c4.metric("🚨 Anomalies", int(df["anomaly"].sum()))
    c5.metric("📊 Avg Trust", f"{df['trust_score'].mean():.1f}")
    with c6:
        st.markdown(f"""
        <div class="threat-meter">
            <div style="font-size:11px; color:#888; margin-bottom:4px;">THREAT LEVEL</div>
            <div style="font-size:22px; color:{threat_color}; font-weight:bold;">
                {threat_icon} {threat_level}
            </div>
            <div style="font-size:10px; color:#666;">{recent_anomalies}/{recent_count} recent events</div>
        </div>
        """, unsafe_allow_html=True)

    st.markdown("---")

    # ── Tabs ───────────────────────────────────────────────────────────────────
    tab1, tab2, tab3, tab4 = st.tabs(["📡 Live Feed", "📈 Analytics", "🤖 AI Security Engine", "ℹ️ System Info"])

    # ── TAB 1: Live Feed ─────────────────────────────────────────────────────
    with tab1:
        st.subheader("📡 Real-Time Authentication Feed")

        # Live event ticker — latest 5 events
        st.markdown("#### 🔔 Latest Events")
        latest = list(reversed(st.session_state.live_logs[-5:]))

        ticker_html = ""
        for evt in latest:
            ts = evt.get("timestamp", "?")
            role = evt.get("role", "?")
            mac_short = evt.get("mac", "??:??")[-5:]
            os_t = evt.get("os", "?")
            result = evt.get("login_result", "?")
            decision = evt.get("access_decision", "?")
            trust = evt.get("trust_score", 0)
            is_anomaly = evt.get("anomaly", 0) == 1

            if is_anomaly:
                card_class = "anomaly"
                badge = '<span class="event-badge badge-anomaly">⚠ ANOMALY</span>'
            elif decision == "ALLOW":
                card_class = "allow"
                badge = '<span class="event-badge badge-allow">✓ ALLOW</span>'
            else:
                card_class = "block"
                badge = '<span class="event-badge badge-block">✕ BLOCK</span>'

            ticker_html += f"""
            <div class="event-card {card_class}">
                <div class="event-time">{ts}</div>
                <div class="event-detail">
                    <b>{role.upper()}</b> · {os_t} · MAC …{mac_short} · Login: {result} · Trust: {trust}
                    {badge}
                </div>
            </div>
            """

        st.markdown(ticker_html, unsafe_allow_html=True)

        st.markdown("---")

        # Live Activity Timeline (last 2 minutes)
        st.markdown("#### 📈 Live Activity Timeline (Last 2 Minutes)")
        timeline_events = [e for e in st.session_state.live_logs
                          if isinstance(e.get("_datetime"), datetime)
                          and (datetime.now() - e["_datetime"]).total_seconds() < 120]

        if timeline_events:
            tl_df = pd.DataFrame(timeline_events)
            tl_df["time_label"] = tl_df["_datetime"].apply(lambda x: x.strftime("%H:%M:%S"))
            
            fig, ax = plt.subplots(figsize=(14, 3))
            fig.patch.set_facecolor('#0e1117')
            ax.set_facecolor('#1c1f26')

            for i, row in tl_df.iterrows():
                color = "#e74c3c" if row["access_decision"] == "BLOCK" else "#2ecc71"
                marker = "x" if row.get("anomaly", 0) == 1 else "o"
                ax.scatter(row["_datetime"], row["trust_score"], c=color, s=60, marker=marker, alpha=0.85, zorder=3)

            ax.axhline(70, color="#2ecc71", linestyle="--", linewidth=1, alpha=0.5, label="ALLOW ≥ 70")
            ax.axhline(40, color="#f39c12", linestyle="--", linewidth=1, alpha=0.5, label="RESTRICT ≥ 40")
            ax.fill_between(ax.get_xlim(), 70, 100, alpha=0.04, color="green")
            ax.fill_between(ax.get_xlim(), 40, 70, alpha=0.04, color="orange")
            ax.fill_between(ax.get_xlim(), 0, 40, alpha=0.04, color="red")
            ax.set_ylim(-5, 105)
            ax.set_ylabel("Trust Score", color='white', fontsize=10)
            ax.set_xlabel("Time", color='white', fontsize=10)
            ax.tick_params(colors='white', labelsize=8)
            ax.legend(facecolor='#1c1f26', labelcolor='white', fontsize=8, loc='lower left')
            for spine in ax.spines.values():
                spine.set_edgecolor('#444')
            plt.xticks(rotation=30)
            plt.tight_layout()
            st.pyplot(fig, use_container_width=True)
        else:
            st.info("Waiting for live events...")

        st.markdown("---")

        # Filterable log table
        st.markdown("#### 📋 Full Authentication Log")
        col_f1, col_f2, col_f3 = st.columns(3)
        filter_role   = col_f1.selectbox("Filter by Role",   ["All"] + sorted(df["role"].unique().tolist()))
        filter_result = col_f2.selectbox("Filter by Result", ["All", "success", "failure"])
        filter_anomaly= col_f3.selectbox("Filter by Anomaly",["All", "Anomaly Only", "Normal Only"])

        filtered = df.copy()
        if filter_role   != "All": filtered = filtered[filtered["role"]   == filter_role]
        if filter_result != "All": filtered = filtered[filtered["login_result"] == filter_result]
        if filter_anomaly == "Anomaly Only": filtered = filtered[filtered["anomaly"]==1]
        if filter_anomaly == "Normal Only":  filtered = filtered[filtered["anomaly"]==0]

        def color_row(val):
            if val == "failure": return "background-color: #3d1a1a; color: #ff6b6b"
            if val == "success": return "background-color: #1a3d2b; color: #6bffb8"
            return ""

        display_cols = ["timestamp","mac","os","role","login_result","hour","access_decision","trust_score","anomaly"]
        # Show newest first
        st.dataframe(
            filtered[display_cols].iloc[::-1].style.map(color_row, subset=["login_result"]),
            use_container_width=True, height=400
        )
        st.caption(f"Showing {len(filtered)} of {len(df)} records · Newest first")

    # ── TAB 2: Analytics ────────────────────────────────────────────────────────
    with tab2:
        st.subheader("📈 Network Analysis")

        row1c1, row1c2 = st.columns(2)

        with row1c1:
            st.markdown("**Login Success vs Failure**")
            fig, ax = plt.subplots(figsize=(5,3))
            fig.patch.set_facecolor('#0e1117')
            ax.set_facecolor('#1c1f26')
            counts = df["login_result"].value_counts()
            bars = ax.bar(counts.index, counts.values,
                          color=["#e74c3c" if k=="failure" else "#2ecc71" for k in counts.index],
                          edgecolor="white", width=0.5)
            for bar in bars:
                ax.text(bar.get_x()+bar.get_width()/2, bar.get_height()+0.2,
                        str(int(bar.get_height())), ha='center', color='white', fontweight='bold')
            ax.tick_params(colors='white'); ax.set_xlabel("Result", color='white'); ax.set_ylabel("Count", color='white')
            for spine in ax.spines.values(): spine.set_edgecolor('#444')
            st.pyplot(fig, use_container_width=True)

        with row1c2:
            st.markdown("**Access Decisions by Role**")
            fig, ax = plt.subplots(figsize=(5,3))
            fig.patch.set_facecolor('#0e1117'); ax.set_facecolor('#1c1f26')
            rd = df.groupby(["role","access_decision"]).size().unstack(fill_value=0)
            rd.plot(kind="bar", color=["#e74c3c","#2ecc71"], ax=ax, edgecolor="white")
            ax.set_xticklabels(ax.get_xticklabels(), rotation=0, color='white')
            ax.tick_params(colors='white'); ax.set_xlabel("Role", color='white'); ax.set_ylabel("Count", color='white')
            ax.legend(["BLOCK","ALLOW"], facecolor='#1c1f26', labelcolor='white')
            for spine in ax.spines.values(): spine.set_edgecolor('#444')
            st.pyplot(fig, use_container_width=True)

        st.markdown("**Hourly Login Activity**")
        fig, ax = plt.subplots(figsize=(12,3))
        fig.patch.set_facecolor('#0e1117'); ax.set_facecolor('#1c1f26')
        hourly = df.groupby(["hour","login_result"]).size().unstack(fill_value=0)
        hourly.plot(kind="bar", stacked=True, color=["#e74c3c","#2ecc71"], ax=ax, edgecolor="white")
        ax.set_xticklabels(ax.get_xticklabels(), rotation=0, color='white')
        ax.tick_params(colors='white'); ax.set_xlabel("Hour of Day", color='white'); ax.set_ylabel("Attempts", color='white')
        ax.legend(["Failure","Success"], facecolor='#1c1f26', labelcolor='white')
        for spine in ax.spines.values(): spine.set_edgecolor('#444')
        st.pyplot(fig, use_container_width=True)

        st.markdown("**Dynamic Trust Score Distribution**")
        fig, ax = plt.subplots(figsize=(12,3))
        fig.patch.set_facecolor('#0e1117'); ax.set_facecolor('#1c1f26')
        colors = df["anomaly"].map({0:"#3498db", 1:"#e74c3c"})
        ax.scatter(range(len(df)), df["trust_score"], c=colors, s=40, alpha=0.8)
        ax.axhline(70, color="#2ecc71",  linestyle="--", linewidth=1.5, label="ALLOW ≥ 70")
        ax.axhline(40, color="#f39c12", linestyle="--", linewidth=1.5, label="RESTRICT ≥ 40")
        ax.fill_between(range(len(df)), 70, 100, alpha=0.06, color="green")
        ax.fill_between(range(len(df)), 40, 70,  alpha=0.06, color="orange")
        ax.fill_between(range(len(df)), 0,  40,  alpha=0.06, color="red")
        ax.tick_params(colors='white'); ax.set_xlabel("Event Index", color='white'); ax.set_ylabel("Trust Score", color='white')
        ax.legend(facecolor='#1c1f26', labelcolor='white')
        for spine in ax.spines.values(): spine.set_edgecolor('#444')
        st.pyplot(fig, use_container_width=True)

    # ── TAB 3: AI Security Engine ────────────────────────────────────────────────
    with tab3:
        st.subheader("🤖 AI Security Engine — Live Prediction")
        st.markdown("Enter device details below to get a real-time access decision from the trained ML models.")

        col_a, col_b = st.columns(2)

        with col_a:
            st.markdown("#### 🖥️ Device Input")
            role_in  = st.selectbox("User Role",  ["student","faculty","guest"])
            os_in    = st.selectbox("Device OS",  ["Windows","Linux","MacOS","Android","Unknown"])
            hour_in  = st.slider("Hour of Login", 0, 23, 10)
            mac_in   = st.selectbox("MAC Address Type", ["Registered Device","Unknown Device"])
            login_in = st.selectbox("Login Attempt", ["success","failure"])

        with col_b:
            st.markdown("#### 🔐 Access Decision")
            if st.button("▶ Run Security Check", use_container_width=True):
                mac_val = "AA:BB:CC:DD:EE:01" if mac_in == "Registered Device" else "FF:FF:FF:FF:FF:99"
                trust   = compute_trust(role_in, hour_in, mac_val, os_in, login_in)
                decision_text, css_class = trust_decision(trust)

                st.markdown(f"""
                <div style='background:#1c1f26; border-radius:10px; padding:20px; margin-top:10px;'>
                    <h4 style='color:#ccc;'>Results</h4>
                    <p style='font-size:18px;'>Trust Score: <span class='{css_class}' style='font-size:28px;'>{trust}/100</span></p>
                    <p style='font-size:20px;'>Decision: <span class='{css_class}'>{decision_text}</span></p>
                    <hr style='border-color:#333;'>
                """, unsafe_allow_html=True)

                # Real ML prediction
                if dt_model and le_mac and le_os and le_role and le_acc:
                    try:
                        known_macs_list = list(le_mac.classes_)
                        mac_enc  = le_mac.transform([mac_val])[0] if mac_val in known_macs_list else 0
                        os_enc   = le_os.transform([os_in])[0]   if os_in   in le_os.classes_  else 0
                        role_enc = le_role.transform([role_in])[0]
                        features = [[mac_enc, os_enc, role_enc, hour_in, trust]]

                        dt_pred  = le_acc.inverse_transform(dt_model.predict(features))[0]
                        svm_pred = svm_model.predict(features)[0]
                        anomaly_label = "⚠️ INTRUSION RISK" if svm_pred == 1 else "✅ Normal"

                        st.markdown(f"""
                            <p>🌲 <b>Decision Tree</b>: <span style='color:#0078d7;font-weight:bold;'>{dt_pred}</span></p>
                            <p>🔵 <b>SVM Threat Level</b>: <span style='color:{"#e74c3c" if svm_pred==1 else "#2ecc71"};font-weight:bold;'>{anomaly_label}</span></p>
                        </div>
                        """, unsafe_allow_html=True)
                    except Exception as e:
                        st.warning(f"ML prediction note: {e}. Showing trust-score based decision.")
                        st.markdown("</div>", unsafe_allow_html=True)
                else:
                    st.info("Run ml_models.py to enable real ML predictions.")
                    st.markdown("</div>", unsafe_allow_html=True)

                # Explanation
                st.markdown("##### 🧠 Trust Score Breakdown")
                breakdown = {
                    "Device (MAC)": "+20" if mac_in == "Registered Device" else "-30",
                    "OS Type": "+10" if os_in != "Unknown" else "-20",
                    "Role": "+15" if role_in=="faculty" else ("+5" if role_in=="student" else "-10"),
                    "Time of Day": "+10" if 8<=hour_in<=18 else ("-20" if hour_in<6 or hour_in>=22 else "0"),
                    "Login Result": "+10" if login_in=="success" else "-15",
                }
                bd_df = pd.DataFrame(list(breakdown.items()), columns=["Factor","Score Impact"])
                st.table(bd_df)

    # ── TAB 4: System Info ──────────────────────────────────────────────────────
    with tab4:
        st.subheader("ℹ️ System Architecture & Project Info")
        col_i1, col_i2 = st.columns(2)

        with col_i1:
            st.markdown("""
            #### 🏗️ Pipeline
            1. **Data Generation** — Simulated RADIUS-style auth logs (110+ records)
            2. **Parser & Rules** — Time/role-based access rules + Trust Score Engine
            3. **ML Models** — Decision Tree (access control) + SVM (intrusion detection)
            4. **Real-Time Dashboard** — Live monitoring with auto-refresh & live prediction

            #### 🔐 Trust Score Formula
            ```
            Trust = f(Device, OS, Role, Time, Behavior)
            ≥ 70 → ALLOW
            40–69 → RESTRICT
            < 40 → BLOCK
            ```

            #### 📡 Real-Time Features
            - **Live Event Simulation** — New auth events generated every few seconds
            - **Auto-Refresh** — Dashboard polls and updates automatically
            - **Threat Level Monitor** — Dynamic threat assessment from recent events
            - **Live Activity Timeline** — Rolling 2-minute event visualization
            - **Session Tracking** — Uptime, live event count, and session stats
            """)

        with col_i2:
            st.markdown("#### 📊 Dataset Summary")
            if df is not None and len(df) > 0:
                st.dataframe(df.groupby("role").agg(
                    Total=("role","count"),
                    Success=("login_result", lambda x: (x=="success").sum()),
                    Anomalies=("anomaly","sum"),
                    Avg_Trust=("trust_score","mean")
                ).round(1), use_container_width=True)

            st.markdown("#### 🏆 Model Results")
            st.markdown(f"""
            | Model | Task | Accuracy |
            |-------|------|---------|
            | Decision Tree | Access Control | **{metrics['dt_accuracy']}%** |
            | SVM (RBF) | Intrusion Detection | **{metrics['svm_accuracy']}%** |
            | K-Means | Device Clustering | Unsupervised |
            """)

            st.markdown("#### 📚 References")
            st.markdown("""
            - DEBAC: Dynamic Explainable Behavior-Based Access Control (IEEE 2023)
            - Zero Trust Architecture SLR (TechRxiv 2025)
            - Context-Based Access Control Using Dynamic Trust Scores (2020)
            - Kindervag, J. — Zero Trust Network Architecture (Forrester, 2010)
            """)

else:
    st.error("⚠️ Data not found. Please run the pipeline first:")
    st.code("cd code\npython generate_data.py\npython parser_and_rules.py\npython ml_models.py\nstreamlit run dashboard.py")

# ── Auto-Refresh Trigger ─────────────────────────────────────────────────────
if st.session_state.live_mode:
    time.sleep(st.session_state.refresh_rate)
    st.rerun()
