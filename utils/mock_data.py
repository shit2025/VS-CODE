# utils/mock_data.py
"""
Mock data for testing without real ZAP connection.
"""

from typing import List, Dict, Any


def mock_alerts() -> List[Dict[str, Any]]:
    """
    Generate fake security alerts for testing.
    
    Returns:
        List of alert dictionaries
    """
    return [
        {
            "id": "A-001",
            "risk": "High",
            "confidence": "Medium",
            "name": "SQL Injection (example)",
            "url": "http://example.local/items.php?id=1",
            "param": "id",
            "evidence": "Example evidence placeholder",
            "cwe": "CWE-89",
        },
        {
            "id": "A-002",
            "risk": "Medium",
            "confidence": "Low",
            "name": "Missing Security Headers (example)",
            "url": "http://example.local/",
            "param": "",
            "evidence": "X-Frame-Options missing",
            "cwe": "CWE-693",
        },
        {
            "id": "A-003",
            "risk": "Low",
            "confidence": "High",
            "name": "Info Disclosure - Server Header (example)",
            "url": "http://example.local/",
            "param": "",
            "evidence": "Server: nginx/1.18.0",
            "cwe": "CWE-200",
        },
    ]


# Test this file when run directly
if __name__ == "__main__":
    alerts = mock_alerts()
    print(f"✅ Generated {len(alerts)} mock alerts:")
    for alert in alerts:
        print(f"   {alert['id']}: {alert['name']} ({alert['risk']})")