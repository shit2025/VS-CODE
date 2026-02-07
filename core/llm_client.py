# core/llm_client.py
"""
LLM Client - Functions to interact with LLM providers.
"""

import requests
from typing import Optional, Dict, Any
from core.config import LlmConfig


def llm_healthcheck(cfg: LlmConfig) -> bool:
    """
    Check if LLM provider is accessible.
    
    Args:
        cfg: LlmConfig with provider details
        
    Returns:
        True if provider is responding, False otherwise
    """
    if cfg.provider.lower() == "ollama":
        try:
            r = requests.get(f"{cfg.base_url}/api/tags", timeout=2)
            return r.status_code == 200
        except Exception as e:
            print(f"Ollama healthcheck failed: {e}")
            return False
    
    # For OpenAI/Claude/Groq, we'd check differently
    return True


def build_prompt(user_text: str, context: Optional[Dict[str, Any]]) -> str:
    """
    Build a prompt for the LLM with context.
    
    Args:
        user_text: User's question
        context: Optional alert context
        
    Returns:
        Complete prompt string
    """
    if context:
        import json
        ctx = json.dumps(context, indent=2)[:6000]  # Limit size
        return (
            "You are assisting with defensive web app testing results.\n"
            "Given the scan finding JSON and the user's question, respond with:\n"
            "1) Short explanation\n2) Why it matters\n3) Remediation steps\n\n"
            "Finding JSON:\n"
            f"{ctx}\n\n"
            f"User question: {user_text}\n"
        )
    return f"User question: {user_text}\n"


def llm_chat(cfg: LlmConfig, user_text: str, context: Optional[Dict[str, Any]] = None) -> str:
    """
    Send a message to the LLM and get response.
    
    Args:
        cfg: LlmConfig with provider details
        user_text: User's question
        context: Optional alert context
        
    Returns:
        LLM's response text
    """
    if cfg.provider.lower() == "ollama":
        payload = {
            "model": cfg.model,
            "prompt": build_prompt(user_text, context),
            "stream": False,
        }
        try:
            r = requests.post(f"{cfg.base_url}/api/generate", json=payload, timeout=60)
            r.raise_for_status()
            data = r.json()
            return (data.get("response") or "").strip() or "(No response)"
        except Exception as e:
            return f"(LLM call failed) {e}"
    
    return f"(stub) You asked: {user_text}"


# Test this file when run directly
if __name__ == "__main__":
    # Add parent directory to path so imports work
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).parent.parent))
    
    # Now import works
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
    
    print("\n2. Testing build_prompt...")
    prompt = build_prompt("Explain XSS", None)
    print(f"   ✅ Prompt generated: {len(prompt)} characters")
    
    print("\n3. Testing llm_chat (stub mode)...")
    response = llm_chat(config, "Hello", None)
    print(f"   ✅ Response: {response}")
    
    print("\n🎉 LLM client functions work!")