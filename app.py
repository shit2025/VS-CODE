# app.py
"""
Main Streamlit Application - ZAP + LLM Security Triage Dashboard
Run with: streamlit run app.py
"""

import time
import streamlit as st
import pandas as pd
from core.config import ZapConfig, LlmConfig
from core.zap_client import (
    zap_healthcheck,
    zap_fetch_alerts,
    get_zap_version,
    get_alert_summary,
    create_zap_client,
    save_zest_script,
    load_zest_into_zap,
    run_zest_script,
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
    defaults = {
        "alerts": [],
        "selected_alert_id": None,
        "chat": [],
        "zap_connected": False,
        "llm_connected": False,
        "zap_version": None,
        "scan_running": False,
        "scan_log": [],
    }
    for key, val in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = val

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

# Default URLs per provider
_default_urls = {"Ollama": "http://localhost:11434", "OpenAI": "https://api.openai.com", "Claude": "https://api.anthropic.com"}
_default_models = {"Ollama": "gemma3:4b", "OpenAI": "gpt-4o-mini", "Claude": "claude-sonnet-4-20250514"}

llm_url = st.sidebar.text_input("LLM Base URL", value=_default_urls.get(provider, "http://localhost:11434"))
model = st.sidebar.text_input("Model", value=_default_models.get(provider, "llama3"))

# API key (only needed for cloud providers)
if provider in ("OpenAI", "Claude"):
    llm_api_key = st.sidebar.text_input("API Key", value="", type="password")
else:
    llm_api_key = ""
    st.sidebar.caption("ℹ️ Ollama runs locally — no API key needed.")

st.sidebar.divider()

# Export section
st.sidebar.subheader("📤 Exports")
st.sidebar.button("Export JSON (stub)", disabled=True)
st.sidebar.button("Export Report (stub)", disabled=True)

# Create config objects
zap_cfg = ZapConfig(base_url=zap_url, api_key=zap_key)
llm_cfg = LlmConfig(provider=provider, base_url=llm_url, model=model, api_key=llm_api_key)

# ============================================================================
# TITLE
# ============================================================================

st.title("🛡️ ZAP + LLM Security Triage Dashboard")

# ============================================================================
# TOP BAR - CONNECTION CONTROLS
# ============================================================================

top1, top2, top3, top4 = st.columns([1, 1, 1, 1])

with top1:
    connect_zap_btn = st.button("Connect ZAP")

with top2:
    connect_llm_btn = st.button("Connect LLM")

with top3:
    zap_status = "✅" if st.session_state.zap_connected else "❌"
    llm_status = "✅" if st.session_state.llm_connected else "❌"
    version_text = f" (v{st.session_state.zap_version})" if st.session_state.zap_version else ""
    st.caption(f"ZAP: {zap_status}{version_text}   LLM: {llm_status}")

with top4:
    pass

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
# SCAN CONFIGURATION
# ============================================================================

st.subheader("🎯 Scan Configuration")

scan_col1, scan_col2 = st.columns([2, 1])

with scan_col1:
    target = st.text_input("Target URL", placeholder="http://localhost:4280")

    scan_mode = st.selectbox("Scan Mode", [
        "Spider only (crawl)",
        "Spider + Active Scan",
        "Fetch existing alerts"
    ])

with scan_col2:
    st.markdown("**Authentication (optional)**")
    st.caption("Leave blank for unauthenticated scan")
    auth_username = st.text_input("Username", placeholder="admin")
    auth_password = st.text_input("Password", placeholder="password", type="password")

# ============================================================================
# SCAN BUTTONS
# ============================================================================

btn_col1, btn_col2, btn_col3 = st.columns([1, 1, 1])

with btn_col1:
    start_scan_btn = st.button("🚀 Start Scan", type="primary",
                               disabled=not st.session_state.zap_connected)

with btn_col2:
    load_alerts_btn = st.button("📋 Load Existing Alerts",
                                disabled=not st.session_state.zap_connected)

with btn_col3:
    load_mock_btn = st.button("🧪 Load Mock Data")

# ============================================================================
# SCAN EXECUTION LOGIC
# ============================================================================

def run_authenticated_scan(zap_cfg, target_url, username, password, scan_mode):
    """Run the full authenticated scan pipeline."""
    zap = create_zap_client(zap_cfg)
    log = st.session_state.scan_log
    log.clear()
    progress_bar = st.progress(0, text="Starting scan...")

    # ----- Step 1: Setup Context -----
    log.append("Setting up scan context...")
    progress_bar.progress(5, text="Setting up context...")

    # Remove old context if exists
    try:
        zap.context.remove_context("AutoScan")
    except:
        pass

    ctx_id = zap.context.new_context("AutoScan")
    zap.context.include_in_context("AutoScan", target_url + ".*")
    zap.context.exclude_from_context("AutoScan", target_url + "/logout.*")
    log.append(f"Context created (ID: {ctx_id})")

    # ----- Step 2: Authentication (if credentials provided) -----
    user_id = None
    if username and password:
        log.append("Configuring authentication...")
        progress_bar.progress(10, text="Configuring authentication...")

        # Set form-based auth
        login_url = target_url + "/login.php"
        login_body = (
            "username%3D%7B%25username%25%7D%26"
            "password%3D%7B%25password%25%7D%26"
            "Login%3DLogin%26"
            "user_token%3D%7B%25user_token%25%7D"
        )
        auth_params = f"loginUrl={login_url}&loginRequestData={login_body}"

        zap.authentication.set_authentication_method(
            ctx_id, "formBasedAuthentication", auth_params
        )
        zap.authentication.set_logged_in_indicator(ctx_id, "\\Qlogout.php\\E")
        zap.authentication.set_logged_out_indicator(ctx_id, "\\Qlogin.php\\E")
        log.append("Form authentication configured")

        # Create user
        user_id = zap.users.new_user(ctx_id, username)
        zap.users.set_authentication_credentials(
            ctx_id, user_id,
            f"username={username}&password={password}"
        )
        zap.users.set_user_enabled(ctx_id, user_id, True)
        log.append(f"User '{username}' created (ID: {user_id})")

        # Enable forced user mode
        zap.forcedUser.set_forced_user(ctx_id, user_id)
        zap.forcedUser.set_forced_user_mode_enabled(True)
        log.append("Forced user mode ENABLED")

        # Run ZEST auth script if it exists
        try:
            run_zest_script(zap_cfg, "dvwa_auth")
            log.append("ZEST auth script executed")
        except:
            log.append("No ZEST auth script found, using form auth only")

        # Seed vulnerability pages
        progress_bar.progress(15, text="Accessing target pages...")
        zap.urlopen(target_url)
        time.sleep(1)

    else:
        log.append("No credentials provided - running unauthenticated scan")
        progress_bar.progress(10, text="Accessing target...")
        zap.urlopen(target_url)
        time.sleep(1)

    # ----- Step 3: Spider -----
    log.append("Starting spider...")
    progress_bar.progress(20, text="Spidering target...")

    if user_id:
        scan_id = zap.spider.scan_as_user(ctx_id, user_id, target_url, recurse=True)
    else:
        scan_id = zap.spider.scan(target_url, recurse=True)

    while int(zap.spider.status(scan_id)) < 100:
        spider_progress = int(zap.spider.status(scan_id))
        overall = 20 + int(spider_progress * 0.3)  # 20-50% range
        progress_bar.progress(overall, text=f"Spidering... {spider_progress}%")
        time.sleep(2)

    results = zap.spider.results(scan_id)
    log.append(f"Spider complete! Found {len(results)} URLs")

    # ----- Step 4: Active Scan (if selected) -----
    if "Active" in scan_mode:
        log.append("Starting active scan (this may take several minutes)...")
        progress_bar.progress(50, text="Active scanning...")

        if user_id:
            scan_id = zap.ascan.scan_as_user(target_url, ctx_id, user_id, recurse=True)
        else:
            scan_id = zap.ascan.scan(target_url, recurse=True)

        while int(zap.ascan.status(scan_id)) < 100:
            ascan_progress = int(zap.ascan.status(scan_id))
            overall = 50 + int(ascan_progress * 0.45)  # 50-95% range
            alert_count = len(zap.core.alerts())
            progress_bar.progress(overall, text=f"Active scanning... {ascan_progress}% ({alert_count} alerts)")
            time.sleep(5)

        log.append("Active scan complete!")

    # ----- Step 5: Disable forced user mode -----
    if user_id:
        zap.forcedUser.set_forced_user_mode_enabled(False)
        log.append("Forced user mode disabled")

    # ----- Step 6: Fetch results -----
    progress_bar.progress(95, text="Fetching results...")
    alerts = zap_fetch_alerts(zap_cfg, count=5000)
    st.session_state.alerts = alerts
    log.append(f"Loaded {len(alerts)} alerts")

    progress_bar.progress(100, text="Scan complete!")
    return alerts


# Handle Start Scan
if start_scan_btn:
    if not target:
        st.warning("Please enter a Target URL.")
    elif scan_mode == "Fetch existing alerts":
        with st.spinner("Fetching alerts from ZAP..."):
            alerts = zap_fetch_alerts(zap_cfg, count=5000)
            st.session_state.alerts = alerts
            st.success(f"Loaded {len(alerts)} alerts from ZAP")
    else:
        try:
            alerts = run_authenticated_scan(zap_cfg, target, auth_username, auth_password, scan_mode)

            # Show scan log
            with st.expander("📜 Scan Log", expanded=False):
                for entry in st.session_state.scan_log:
                    st.text(entry)

            # Show summary
            summary = get_alert_summary(zap_cfg)
            st.success(
                f"Scan complete! Found: "
                f"🔴 {summary.get('High', 0)} High, "
                f"🟠 {summary.get('Medium', 0)} Medium, "
                f"🟡 {summary.get('Low', 0)} Low, "
                f"🔵 {summary.get('Informational', 0)} Info"
            )
        except Exception as e:
            st.error(f"Scan failed: {str(e)}")

# Handle Load Existing Alerts
if load_alerts_btn:
    with st.spinner("Fetching alerts from ZAP..."):
        alerts = zap_fetch_alerts(zap_cfg, count=5000)
        st.session_state.alerts = alerts
        if alerts:
            st.success(f"Loaded {len(alerts)} alerts from ZAP")
        else:
            st.info("No alerts found in ZAP. Run a scan first.")

# Handle Load Mock Data
if load_mock_btn:
    st.session_state.alerts = mock_alerts()
    st.success("Loaded mock data (3 sample alerts)")

st.divider()

# ============================================================================
# MAIN CONTENT - TWO COLUMNS
# ============================================================================

left, right = st.columns([1.35, 1])

# ============================================================================
# LEFT COLUMN - ALERTS PANEL
# ============================================================================

with left:
    st.subheader("🔍 Alerts")

    if st.session_state.alerts:
        alerts = st.session_state.alerts

        # Build dataframe
        rows = []
        for a in alerts:
            rows.append({
                "ID": str(a.get("id", a.get("pluginId", ""))),
                "Risk": a.get("risk", "Unknown"),
                "Alert": a.get("alert", a.get("name", "Unknown")),
                "URL": a.get("url", "N/A"),
                "CWE": a.get("cweid", a.get("cwe", "N/A")),
            })

        df = pd.DataFrame(rows)

        # Risk filter
        risk_filter = st.multiselect(
            "Filter by risk",
            ["High", "Medium", "Low", "Informational"],
            default=["High", "Medium"]
        )
<<<<<<< HEAD
        if risk_filter:
            df = df[df["Risk"].isin(risk_filter)]

        # Display table
        st.dataframe(df, use_container_width=True, height=300)

        # Alert selector
        alert_options = {
            f"{a.get('alert', a.get('name', 'Unknown'))} [{a.get('risk', '')}] - {a.get('url', '')[:50]}": a
            for a in alerts
            if a.get("risk", "") in risk_filter
        }

        if alert_options:
            selected_key = st.selectbox("Select alert for details", list(alert_options.keys())[:50])
            selected_alert = alert_options.get(selected_key)

            if selected_alert:
                st.session_state.selected_alert_id = str(
                    selected_alert.get("id", selected_alert.get("pluginId", ""))
                )

                # Alert details
                st.markdown(f"**{selected_alert.get('alert', selected_alert.get('name', ''))}**")
                st.markdown(f"**Risk:** {selected_alert.get('risk', 'N/A')} | "
                           f"**Confidence:** {selected_alert.get('confidence', 'N/A')} | "
                           f"**CWE:** {selected_alert.get('cweid', selected_alert.get('cwe', 'N/A'))}")
                st.markdown(f"**URL:** `{selected_alert.get('url', 'N/A')}`")
                st.markdown(f"**Parameter:** `{selected_alert.get('param', 'N/A')}`")

                if selected_alert.get("attack"):
                    st.markdown(f"**Attack:** `{selected_alert.get('attack')}`")

                if selected_alert.get("evidence"):
                    st.markdown(f"**Evidence:** `{str(selected_alert.get('evidence'))[:200]}`")

                # Expandable sections
                if selected_alert.get("description"):
                    with st.expander("Description"):
                        st.write(selected_alert["description"])

                if selected_alert.get("solution"):
                    with st.expander("Solution"):
                        st.write(selected_alert["solution"])

                if selected_alert.get("reference"):
                    with st.expander("References"):
                        st.write(selected_alert["reference"])

                # LLM explain button
                if st.session_state.llm_connected:
                    question = f"Explain this vulnerability and suggest remediation: {selected_alert.get('alert', '')} found at {selected_alert.get('url', '')} on parameter {selected_alert.get('param', 'N/A')}"
                    if st.button("🤖 Explain with LLM"):
                        with st.spinner("Asking LLM..."):
                            alert_name = selected_alert.get("alert", selected_alert.get("name", ""))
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

=======
        st.session_state.selected_alert_id = selected
        
        # Find selected alert
        selected_alert = next(a for a in alerts if a["id"] == selected)
        
        # Display alert details
        st.subheader("Alert details")
        st.write(f"**{selected_alert['name']}**")
        st.write(f"Risk: **{selected_alert['risk']}** | Confidence: **{selected_alert['confidence']}**")
        st.write(f"URL: `{selected_alert['url']}`")
        
        if selected_alert.get("param"):
            st.write(f"Parameter: `{selected_alert['param']}`")
        
        st.write(f"Evidence: {selected_alert.get('evidence','')}")
        st.write(f"CWE: {selected_alert.get('cwe','')}")
        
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
                    "content": f"[Alert {selected_alert['id']}] {question}"
                })
                ans = llm_chat(llm_cfg, question, context=selected_alert, history=st.session_state.chat)
                st.session_state.chat.append({
                    "role": "assistant",
                    "content": ans
                })
                st.rerun()
    
>>>>>>> LLM_Nishant
    else:
        st.info("No alerts loaded yet. Configure your target above and click **Start Scan**, or click **Load Existing Alerts**.")

# ============================================================================
# RIGHT COLUMN - CHAT PANEL
# ============================================================================

with right:
    st.subheader("💬 Chat")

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
            answer = llm_chat(llm_cfg, user_text, context=context, history=st.session_state.chat)
        else:
            answer = "(LLM not connected) " + user_text

        st.session_state.chat.append({"role": "assistant", "content": answer})
        st.rerun()

# ============================================================================
# FOOTER
# ============================================================================

st.sidebar.divider()
st.sidebar.caption("💡 Tip: Enter credentials for authenticated scanning, or leave blank for public scan.")