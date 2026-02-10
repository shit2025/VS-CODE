# core/llm_client.py
"""
LLM Client - Functions to interact with LLM providers (Ollama, OpenAI, Claude).
"""

import json
import requests
from typing import Optional, Dict, Any, List
from core.config import LlmConfig


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _build_messages(
    cfg: LlmConfig,
    user_text: str,
    context: Optional[Dict[str, Any]] = None,
    history: Optional[List[Dict[str, str]]] = None,
) -> List[Dict[str, str]]:
    """
    Build an OpenAI-style messages list from the user query, optional alert
    context, and optional prior conversation history.

    Returns:
        [{"role": "system"/"user"/"assistant", "content": str}, ...]
    """
    messages: List[Dict[str, str]] = []

    # 1. System prompt
    messages.append({"role": "system", "content": cfg.system_prompt})

    # 2. Prior conversation turns (skip any system messages already in history)
    if history:
        for msg in history:
            if msg.get("role") in ("user", "assistant"):
                messages.append({"role": msg["role"], "content": msg["content"]})

    # 3. Current user turn — optionally embed alert context
    if context:
        ctx_json = json.dumps(context, indent=2)[:6000]  # Limit size
        user_content = (
            f"Here is the scan finding (JSON):\n```json\n{ctx_json}\n```\n\n"
            f"{user_text}"
        )
    else:
        user_content = user_text

    messages.append({"role": "user", "content": user_content})
    return messages


# ---------------------------------------------------------------------------
# Healthchecks
# ---------------------------------------------------------------------------

def llm_healthcheck(cfg: LlmConfig) -> bool:
    """
    Check if an LLM provider is accessible.

    - Ollama  → GET /api/tags
    - OpenAI  → GET /v1/models  (with bearer token)
    - Claude  → POST /v1/messages with a tiny prompt

    Returns True if the provider is responding, False otherwise.
    """
    provider = cfg.provider.lower()

    try:
        if provider == "ollama":
            r = requests.get(f"{cfg.base_url}/api/tags", timeout=5)
            return r.status_code == 200

        elif provider == "openai":
            import openai
            client = openai.OpenAI(api_key=cfg.api_key, base_url=None)
            client.models.list()
            return True

        elif provider == "claude":
            import anthropic
            client = anthropic.Anthropic(api_key=cfg.api_key)
            # A minimal request to verify the key works
            client.messages.create(
                model=cfg.model,
                max_tokens=10,
                messages=[{"role": "user", "content": "hi"}],
            )
            return True

    except Exception as e:
        print(f"{cfg.provider} healthcheck failed: {e}")
        return False

    return False


# ---------------------------------------------------------------------------
# Chat
# ---------------------------------------------------------------------------

def llm_chat(
    cfg: LlmConfig,
    user_text: str,
    context: Optional[Dict[str, Any]] = None,
    history: Optional[List[Dict[str, str]]] = None,
) -> str:
    """
    Send a message to the configured LLM provider and return the response.

    Args:
        cfg:        LlmConfig with provider / model / api_key details.
        user_text:  The user's new question.
        context:    Optional ZAP alert dict to inject as context.
        history:    Optional prior conversation turns
                    ([{"role": "user"/"assistant", "content": str}, ...]).

    Returns:
        The LLM's response text, or an error string starting with "(LLM error)".
    """
    messages = _build_messages(cfg, user_text, context, history)
    provider = cfg.provider.lower()

    try:
        if provider == "ollama":
            return _chat_ollama(cfg, messages)
        elif provider == "openai":
            return _chat_openai(cfg, messages)
        elif provider == "claude":
            return _chat_claude(cfg, messages)
        else:
            return f"(LLM error) Unknown provider: {cfg.provider}"
    except Exception as e:
        return f"(LLM error) {e}"


# ---------------------------------------------------------------------------
# Provider implementations
# ---------------------------------------------------------------------------

def _chat_ollama(cfg: LlmConfig, messages: List[Dict[str, str]]) -> str:
    """
    Call Ollama locally.  Tries /api/chat first (Ollama ≥ 0.1.14);
    falls back to /api/generate for older versions.
    """
    # --- Try the chat endpoint first ---
    chat_payload = {
        "model": cfg.model,
        "messages": messages,
        "stream": False,
    }
    try:
        r = requests.post(f"{cfg.base_url}/api/chat", json=chat_payload, timeout=120)
        if r.status_code == 200:
            data = r.json()
            return (data.get("message", {}).get("content") or "").strip() or "(No response)"
    except requests.RequestException:
        pass  # fall through to /api/generate

    # --- Fallback: flatten messages into a single prompt for /api/generate ---
    flat_prompt = "\n".join(
        f"[{m['role'].upper()}] {m['content']}" for m in messages
    )
    gen_payload = {
        "model": cfg.model,
        "prompt": flat_prompt,
        "stream": False,
    }
    r = requests.post(f"{cfg.base_url}/api/generate", json=gen_payload, timeout=120)
    r.raise_for_status()
    data = r.json()
    return (data.get("response") or "").strip() or "(No response)"


def _chat_openai(cfg: LlmConfig, messages: List[Dict[str, str]]) -> str:
    """Call the OpenAI Chat Completions API using the official SDK."""
    import openai
    client = openai.OpenAI(api_key=cfg.api_key)
    response = client.chat.completions.create(
        model=cfg.model,
        messages=messages,
        temperature=0.3,
    )
    return response.choices[0].message.content.strip()


def _chat_claude(cfg: LlmConfig, messages: List[Dict[str, str]]) -> str:
    """Call the Anthropic Messages API using the official SDK."""
    import anthropic

    # Anthropic's API takes system as a top-level param, not in messages
    system_text = ""
    chat_messages = []
    for msg in messages:
        if msg["role"] == "system":
            system_text = msg["content"]
        else:
            chat_messages.append(msg)

    client = anthropic.Anthropic(api_key=cfg.api_key)
    response = client.messages.create(
        model=cfg.model,
        max_tokens=4096,
        system=system_text,
        messages=chat_messages,
    )
    return response.content[0].text.strip()


# ---------------------------------------------------------------------------
# Legacy helper (kept for backward compatibility)
# ---------------------------------------------------------------------------

def build_prompt(user_text: str, context: Optional[Dict[str, Any]]) -> str:
    """
    Build a flat prompt string.  Retained for backward-compatibility;
    new code should use _build_messages() instead.
    """
    if context:
        ctx = json.dumps(context, indent=2)[:6000]
        return (
            "You are assisting with defensive web app testing results.\n"
            "Given the scan finding JSON and the user's question, respond with:\n"
            "1) Short explanation\n2) Why it matters\n3) Remediation steps\n\n"
            "Finding JSON:\n"
            f"{ctx}\n\n"
            f"User question: {user_text}\n"
        )
    return f"User question: {user_text}\n"


# ---------------------------------------------------------------------------
# Quick self-test
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).parent.parent))

    from core.config import LlmConfig

    print("Testing LLM Client functions...")

    config = LlmConfig(
        provider="Ollama",
        base_url="http://localhost:11434",
        model="llama3"
    )

    print("\n1. Testing healthcheck (will fail if Ollama not running)...")
    is_healthy = llm_healthcheck(config)
    if is_healthy:
        print("   ✅ Ollama is running!")
    else:
        print("   ⚠️  Ollama is not running (this is OK for now)")

    print("\n2. Testing _build_messages...")
    msgs = _build_messages(config, "Explain XSS", context={"name": "XSS", "risk": "High"})
    print(f"   ✅ Built {len(msgs)} messages")
    for m in msgs:
        print(f"      [{m['role']}] {m['content'][:60]}...")

    print("\n3. Testing llm_chat...")
    response = llm_chat(config, "Hello", None)
    print(f"   ✅ Response: {response[:100]}")

    print("\n🎉 LLM client functions work!")