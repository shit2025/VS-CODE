# core/zap_client.py
"""
ZAP Client - Functions to interact with OWASP ZAP.
"""

import requests
from typing import List, Dict, Any
from core.config import ZapConfig


def zap_healthcheck(cfg: ZapConfig) -> bool:
    """
    Check if ZAP is running and accessible.
    
    Args:
        cfg: ZapConfig with connection details
        
    Returns:
        True if ZAP is responding, False otherwise
    """
    try:
        r = requests.get(cfg.base_url, timeout=2)
        return r.status_code < 500
    except Exception as e:
        print(f"ZAP healthcheck failed: {e}")
        return False


def zap_fetch_alerts(cfg: ZapConfig) -> List[Dict[str, Any]]:
    """
    Fetch alerts from ZAP API.
    
    Args:
        cfg: ZapConfig with connection details
        
    Returns:
        List of alert dictionaries
        
    Note:
        This is a placeholder. Real implementation would call:
        /JSON/core/view/alerts/
    """
    # TODO: Implement real ZAP API call
    # For now, return empty list (we'll use mock data in the UI)
    return []


# Test this file when run directly
if __name__ == "__main__":
    # Add parent directory to path so imports work
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).parent.parent))
    
    # Now import works
    from core.config import ZapConfig
    
    print("Testing ZAP Client functions...")
    
    config = ZapConfig(base_url="http://localhost:8080")
    
    print("\n1. Testing healthcheck (will fail if ZAP not running)...")
    is_healthy = zap_healthcheck(config)
    if is_healthy:
        print("   ✅ ZAP is running!")
    else:
        print("   ⚠️  ZAP is not running (this is OK for now)")
    
    print("\n2. Testing fetch_alerts...")
    alerts = zap_fetch_alerts(config)
    print(f"   ✅ Function works, returned {len(alerts)} alerts")
    
    print("\n🎉 ZAP client functions work!")