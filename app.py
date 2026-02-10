# app.py
"""
Main Streamlit Application - ZAP + LLM Security Triage Dashboard
Run with: streamlit run app.py
"""

import streamlit as st
import pandas as pd
from core.config import ZapConfig, LlmConfig
from core.zap_client import (
    zap_healthcheck,
    zap_fetch_alerts,
    get_zap_version,
    start_spider,
    get_spider_progress,
    start_active_scan,
    get_active_scan_progress,
    get_alert_summary
)
from core.llm_client import llm_healthcheck, llm_chat
from utils.mock_data import mock_alerts

# ============================================================================
# PAGE CONFIG
# ============================================================================

st.set_page_config(
    page_title="ZAP + LLM Triage UI",
    layout="wide"
)

# ============================================================================
# SESSION STATE INITIALIZATION
# ============================================================================

def init_session_state():
    """Initialize all session state variables"""
    if "alerts" not in st.session_state:
        st.session_state.alerts = []

    if "selected_alert_id" not in st.session_state:
        st.session_state.selected_alert_id = None

    if "chat" not in st.session_state:
        st.session_state.chat = []

    if "zap_connected" not in st.session_state:
        st.session_state.zap_connected = False

    if "llm_connected" not in st.session_state:
        st.session_state.llm_connected = False

    if "zap_version" not in st.session_state:
        st.session_state.zap_version = None

    if "scan_running" not in st.session_state:
        st.session_state.scan_running = False

    if "target_url" not in st.session_state:
        st.session_state.target_url = ""

# Initialize state
init_session_state()

# ============================================================================
# SIDEBAR - CONFIGURATION
# ============================================================================

st.sidebar.header("⚙️ Connections")

# ZAP Configuration
st.sidebar.subheader("ZAP Configuration")
zap_url = st.sidebar.text_input("ZAP Base URL", value="http://localhost:8080")
zap_key = st.sidebar.text_input("ZAP API Key", value="", type="password",
                                 help="Find this in ZAP: Tools → Options → API")

st.sidebar.divider()

# LLM Configuration
st.sidebar.subheader("LLM Configuration")
provider = st.sidebar.selectbox("Provider", ["Ollama", "OpenAI", "Claude"])
llm_url = st.sidebar.text_input("LLM Base URL", value="http://localhost:11434")
model = st.sidebar.text_input("Model", value="llama3")

st.sidebar.divider()

# Export section
st.sidebar.subheader("📤 Exports")
st.sidebar.button("Export JSON (stub)", disabled=True)
st.sidebar.button("Export Report (stub)", disabled=True)

# Create config objects from sidebar inputs
zap_cfg = ZapConfig(base_url=zap_url, api_key=zap_key)
llm_cfg = LlmConfig(provider=provider, base_url=llm_url, model=model)

# ============================================================================
# TOP BAR - CONNECTION CONTROLS
# ============================================================================

st.title("🛡️ ZAP + LLM Security Triage Dashboard")

top1, top2, top3, top4, top5 = st.columns([3, 2, 1, 1, 2])

with top1:
    target = st.text_input("Target URL", placeholder="http://testphp.vulnweb.com")

with top2:
    scan_mode = st.selectbox("Mode", [
        "Spider only (crawl)",
        "Spider + Active Scan",
        "Fetch existing alerts"
    ])

with top3:
    connect_zap_btn = st.button("Connect ZAP")

with top4:
    connect_llm_btn = st.button("Connect LLM")

with top5:
    zap_status = "✅" if st.session_state.zap_connected else "❌"
    llm_status = "✅" if st.session_state.llm_connected else "❌"
    version_text = f" (v{st.session_state.zap_version})" if st.session_state.zap_version else ""
    st.caption(f"ZAP: {zap_status}{version_text}   LLM: {llm_status}")

# ============================================================================
# CONNECTION LOGIC
# ============================================================================

# Handle ZAP connection
if connect_zap_btn:
    if not zap_key:
        st.warning("Please enter your ZAP API Key in the sidebar first.")
    else:
        with st.spinner("Connecting to ZAP..."):
            is_healthy = zap_healthcheck(zap_cfg)
            if is_healthy:
                st.session_state.zap_connected = True
                st.session_state.zap_version = get_zap_version(zap_cfg)
                st.success(f"Connected to ZAP v{st.session_state.zap_version} at {zap_url}")
            else:
                st.session_state.zap_connected = False
                st.session_state.zap_version = None
                st.error(f"Failed to connect to ZAP at {zap_url}. Make sure ZAP is running.")

# Handle LLM connection
if connect_llm_btn:
    with st.spinner("Connecting to LLM..."):
        is_healthy = llm_healthcheck(llm_cfg)
        if is_healthy:
            st.session_state.llm_connected = True
            st.success(f"Connected to {provider} ({model})")
        else:
            st.session_state.llm_connected = False
            st.error(f"Failed to connect to {provider} at {llm_url}. Is it running?")

st.divider()

# ============================================================================
# MAIN LAYOUT - TWO COLUMNS
# ============================================================================

left, right = st.columns([1.35, 1])

# ============================================================================
# LEFT COLUMN - ALERTS PANEL
# ============================================================================

with left:
    st.subheader("Alerts")

    row = st.columns([1, 1, 1, 2])

    with row[0]:
        load_btn = st.button("Load Alerts")

    with row[1]:
        scan_btn = st.button("Start Scan")

    with row[2]:
        mock_btn = st.button("Load Mock Data")

    # ---- Load real alerts from ZAP ----
    if load_btn:
        if not st.session_state.zap_connected:
            st.warning("Connect to ZAP first (enter API key in sidebar, then click Connect ZAP).")
        else:
            with st.spinner("Fetching alerts from ZAP..."):
                real_alerts = zap_fetch_alerts(zap_cfg, base_url=target if target else None)
                if real_alerts:
                    st.session_state.alerts = real_alerts
                    summary = get_alert_summary(zap_cfg)
                    st.success(
                        f"Loaded {len(real_alerts)} alerts — "
                        f"High: {summary['High']}, Medium: {summary['Medium']}, "
                        f"Low: {summary['Low']}, Info: {summary['Informational']}"
                    )
                else:
                    st.info("No alerts found in ZAP. Try running a scan first.")

    # ---- Start a real scan ----
    if scan_btn:
        if not st.session_state.zap_connected:
            st.warning("Connect to ZAP first.")
        elif not target:
            st.warning("Enter a target URL above.")
        else:
            # Spider phase
            with st.status("Scanning...", expanded=True) as status:
                st.write(f"Target: {target}")
                st.write(f"Mode: {scan_mode}")

                # Step 1: Spider
                st.write("🕷️ Starting spider (crawling)...")
                spider_id = start_spider(zap_cfg, target)
                spider_bar = st.progress(0, text="Spider: 0%")

                import time
                while True:
                    progress = get_spider_progress(zap_cfg, spider_id)
                    spider_bar.progress(min(progress, 100), text=f"Spider: {progress}%")
                    if progress >= 100:
                        break
                    time.sleep(2)

                st.write("✅ Spider complete!")

                # Step 2: Active Scan (if selected)
                if scan_mode == "Spider + Active Scan":
                    st.write("⚔️ Starting active scan...")
                    st.write("⚠️ This sends real attack payloads — only on authorized targets!")
                    scan_id = start_active_scan(zap_cfg, target)
                    active_bar = st.progress(0, text="Active Scan: 0%")

                    while True:
                        progress = get_active_scan_progress(zap_cfg, scan_id)
                        active_bar.progress(min(progress, 100), text=f"Active Scan: {progress}%")
                        if progress >= 100:
                            break
                        time.sleep(5)

                    st.write("✅ Active scan complete!")

                # Step 3: Fetch results
                st.write("📋 Fetching alerts...")
                real_alerts = zap_fetch_alerts(zap_cfg, base_url=target)
                st.session_state.alerts = real_alerts

                summary = get_alert_summary(zap_cfg)
                status.update(label="Scan complete!", state="complete")
                st.write(
                    f"Found {len(real_alerts)} alerts — "
                    f"High: {summary['High']}, Medium: {summary['Medium']}, "
                    f"Low: {summary['Low']}, Info: {summary['Informational']}"
                )

    # ---- Load mock data (for testing without ZAP) ----
    if mock_btn:
        st.session_state.alerts = mock_alerts()
        st.info("Loaded mock data (no ZAP connection needed)")

    # ============================================================================
    # DISPLAY ALERTS
    # ============================================================================

    alerts = st.session_state.alerts

    if alerts:
        # Build dataframe - handle both real ZAP alerts and mock alerts
        df = pd.DataFrame(alerts)

        # Real ZAP alerts use 'alert' for name, mock uses 'name'
        if 'alert' in df.columns and 'name' not in df.columns:
            df['name'] = df['alert']

        # Real ZAP alerts use 'cweid', mock uses 'cwe'
        if 'cweid' in df.columns and 'cwe' not in df.columns:
            df['cwe'] = df['cweid']

        # Real ZAP alerts might not have 'id', use index
        if 'id' not in df.columns:
            df['id'] = [str(i) for i in range(len(df))]
            # Add id back to session state alerts
            for i, alert in enumerate(st.session_state.alerts):
                alert['id'] = str(i)

        show_cols = [c for c in ["id", "risk", "confidence", "name", "url", "param"] if c in df.columns]
        st.dataframe(df[show_cols], use_container_width=True, height=240)

        # Alert selection
        ids = [str(a.get("id", i)) for i, a in enumerate(alerts)]
        if st.session_state.selected_alert_id not in ids:
            st.session_state.selected_alert_id = ids[0]

        # Build display labels for the dropdown
        alert_labels = {}
        for a in alerts:
            aid = str(a.get("id", ""))
            name = a.get("name", a.get("alert", "Unknown"))
            risk = a.get("risk", "?")
            alert_labels[aid] = f"[{risk}] {name}"

        selected = st.selectbox(
            "Select an alert",
            options=ids,
            index=ids.index(st.session_state.selected_alert_id),
            format_func=lambda x: alert_labels.get(x, x)
        )
        st.session_state.selected_alert_id = selected

        # Find selected alert
        selected_alert = next(a for a in alerts if str(a.get("id", "")) == selected)

        # Display alert details
        st.subheader("Alert Details")
        alert_name = selected_alert.get("name", selected_alert.get("alert", "Unknown"))
        st.write(f"**{alert_name}**")
        st.write(f"Risk: **{selected_alert.get('risk', 'N/A')}** | "
                 f"Confidence: **{selected_alert.get('confidence', 'N/A')}**")
        st.write(f"URL: `{selected_alert.get('url', 'N/A')}`")

        if selected_alert.get("param"):
            st.write(f"Parameter: `{selected_alert['param']}`")

        if selected_alert.get("evidence"):
            st.write(f"Evidence: {selected_alert['evidence']}")

        cwe = selected_alert.get("cwe", selected_alert.get("cweid", ""))
        if cwe:
            st.write(f"CWE: {cwe}")

        # Show description and solution if available (real ZAP alerts have these)
        if selected_alert.get("description"):
            with st.expander("📖 Description"):
                st.write(selected_alert["description"])

        if selected_alert.get("solution"):
            with st.expander("🔧 Solution"):
                st.write(selected_alert["solution"])

        if selected_alert.get("reference"):
            with st.expander("📚 References"):
                st.write(selected_alert["reference"])

        # Action buttons
        c1, c2, c3 = st.columns([1, 1, 2])

        with c1:
            explain_btn = st.button("Explain w/ LLM")

        with c2:
            st.button("Add to Report (stub)")

        if explain_btn:
            if not st.session_state.llm_connected:
                st.warning("LLM not connected. Click Connect LLM in the top bar.")
            else:
                question = "Explain this finding and provide remediation steps."
                st.session_state.chat.append({
                    "role": "user",
                    "content": f"[Alert: {alert_name}] {question}"
                })
                ans = llm_chat(llm_cfg, question, context=selected_alert)
                st.session_state.chat.append({
                    "role": "assistant",
                    "content": ans
                })
                st.rerun()

    else:
        st.info("No alerts loaded yet. Click **Load Alerts**, **Start Scan**, or **Load Mock Data**.")

# ============================================================================
# RIGHT COLUMN - CHAT PANEL
# ============================================================================

with right:
    st.subheader("Chat")

    # Display chat history
    for msg in st.session_state.chat:
        with st.chat_message(msg["role"]):
            st.write(msg["content"])

    # Chat options
    use_selected = st.checkbox("Use selected alert as context", value=True)
    include_evidence = st.checkbox("Include evidence snippet", value=True)

    # Chat input
    user_text = st.chat_input("Ask about the results…")

    if user_text:
        st.session_state.chat.append({"role": "user", "content": user_text})

        # Get context if selected
        context = None
        if use_selected and st.session_state.alerts and st.session_state.selected_alert_id:
            sel = next(
                (a for a in st.session_state.alerts
                 if str(a.get("id", "")) == st.session_state.selected_alert_id),
                None
            )
            if sel:
                context = dict(sel)
                if not include_evidence:
                    context.pop("evidence", None)

        # Get LLM response
        if st.session_state.llm_connected:
            answer = llm_chat(llm_cfg, user_text, context=context)
        else:
            answer = "(LLM not connected) " + user_text

        st.session_state.chat.append({"role": "assistant", "content": answer})
        st.rerun()

# ============================================================================
# FOOTER
# ============================================================================

st.sidebar.divider()
st.sidebar.caption("💡 Tip: Enter your ZAP API key in the sidebar, click Connect ZAP, then scan a target!")
