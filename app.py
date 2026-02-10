# app.py
"""
Main Streamlit Application - ZAP + LLM Security Triage Dashboard
Run with: streamlit run app.py
"""

import streamlit as st
import pandas as pd
from core.config import ZapConfig, LlmConfig
from core.zap_client import zap_healthcheck, zap_fetch_alerts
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
        st.session_state.chat = []  # list of {"role": "user"/"assistant", "content": str}
    
    if "zap_connected" not in st.session_state:
        st.session_state.zap_connected = False
    
    if "llm_connected" not in st.session_state:
        st.session_state.llm_connected = False

# Initialize state
init_session_state()

# ============================================================================
# TOP BAR - CONNECTION CONTROLS
# ============================================================================

st.title("🛡️ ZAP + LLM Security Triage Dashboard")

top1, top2, top3, top4, top5 = st.columns([3, 2, 1, 1, 2])

with top1:
    target = st.text_input("Target URL", placeholder="http://example.com")

with top2:
    scan_mode = st.selectbox("Mode", ["Passive only", "Spider + Passive", "Spider + Active (if allowed)"])

with top3:
    if st.button("Connect ZAP"):
        st.session_state.zap_connected = True

with top4:
    if st.button("Connect LLM"):
        st.session_state.llm_connected = True

with top5:
    st.caption(
        f"ZAP: {'✅' if st.session_state.zap_connected else '❌'}   "
        f"LLM: {'✅' if st.session_state.llm_connected else '❌'}"
    )

st.divider()

# ============================================================================
# SIDEBAR - CONFIGURATION
# ============================================================================

st.sidebar.header("⚙️ Connections")

# ZAP Configuration
st.sidebar.subheader("ZAP Configuration")
zap_url = st.sidebar.text_input("ZAP Base URL", value="http://localhost:8080")
zap_key = st.sidebar.text_input("ZAP API Key (optional)", value="", type="password")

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

# Apply healthchecks after connect button press
if st.session_state.zap_connected:
    st.session_state.zap_connected = zap_healthcheck(zap_cfg)

if st.session_state.llm_connected:
    st.session_state.llm_connected = llm_healthcheck(llm_cfg)

# ============================================================================
# MAIN LAYOUT - TWO COLUMNS
# ============================================================================

left, right = st.columns([1.35, 1])

# ============================================================================
# LEFT COLUMN - ALERTS PANEL
# ============================================================================

with left:
    st.subheader("Alerts")
    
    row = st.columns([1, 1, 2])
    
    with row[0]:
        if st.button("Load Alerts"):
            # Load mock data for now
            st.session_state.alerts = mock_alerts()
    
    with row[1]:
        if st.button("Start Scan (stub)"):
            st.info("Scan functionality coming soon")
    
    alerts = st.session_state.alerts
    
    if alerts:
        # Display alerts table
        df = pd.DataFrame(alerts)
        show_cols = ["id", "risk", "confidence", "name", "url", "param"]
        st.dataframe(df[show_cols], use_container_width=True, height=240)
        
        # Alert selection
        ids = [a["id"] for a in alerts]
        if st.session_state.selected_alert_id not in ids:
            st.session_state.selected_alert_id = ids[0]
        
        selected = st.selectbox(
            "Select an alert",
            options=ids,
            index=ids.index(st.session_state.selected_alert_id)
        )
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
    
    else:
        st.info("No alerts loaded yet. Click **Load Alerts** (or Start Scan stub).")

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
        # Add user message
        st.session_state.chat.append({"role": "user", "content": user_text})
        
        # Get context if selected
        context = None
        if use_selected and st.session_state.alerts and st.session_state.selected_alert_id:
            sel = next(a for a in st.session_state.alerts if a["id"] == st.session_state.selected_alert_id)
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
st.sidebar.caption("💡 Tip: Load alerts, select one, then chat about it!")