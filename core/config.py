# core/config.py
"""
Configuration data structures.
These hold settings for ZAP and LLM connections.
"""

from dataclasses import dataclass


@dataclass
class ZapConfig:
    """
    Configuration for ZAP connection.
    
    Example:
        config = ZapConfig(
            base_url="http://localhost:8080",
            api_key="your-key-here"
        )
    """
    base_url: str
    api_key: str = ""


@dataclass
class LlmConfig:
    """
    Configuration for LLM provider.
    
    Example:
        config = LlmConfig(
            provider="Ollama",
            base_url="http://localhost:11434",
            model="llama3"
        )
    """
    provider: str  # "Ollama" / "OpenAI" / "Claude"
    base_url: str  # for Ollama: http://localhost:11434
    model: str


# Test this file when run directly
if __name__ == "__main__":
    print("Testing ZapConfig...")
    zap = ZapConfig(base_url="http://localhost:8080", api_key="test123")
    print(f"✅ ZapConfig: {zap.base_url}")
    
    print("\nTesting LlmConfig...")
    llm = LlmConfig(provider="Ollama", base_url="http://localhost:11434", model="llama3")
    print(f"✅ LlmConfig: {llm.provider} with model {llm.model}")
    
    print("\n🎉 All configs work!")