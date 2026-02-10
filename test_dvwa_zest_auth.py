"""
DVWA ZEST Authentication Script Generator

This script creates a ZEST authentication script for DVWA that:
1. GETs the login page to extract the CSRF token (user_token)
2. POSTs login credentials along with the extracted token
3. Verifies login succeeded by checking for 'logout.php' in response

This is exactly what your AI/LLM would generate after analyzing DVWA's login page HTML.
Run from project root: python test_dvwa_zest_auth.py
"""

import json
from core.config import ZapConfig
from core.zap_client import save_zest_script, load_zest_into_zap, run_zest_script, list_zap_scripts

# ============================================================
# Step 1: Define the ZEST script (AI would generate this)
# ============================================================

dvwa_auth_zest = {
    "about": "This is a Zest script. For more details about Zest visit https://developer.mozilla.org/en-US/docs/Zest",
    "zestVersion": "0.3",
    "title": "DVWA Authentication",
    "description": "Authenticates to DVWA handling CSRF token extraction",
    "prefix": "http://localhost:4280",
    "type": "StandAloneScript",
    "parameters": {
        "tokenStart": "value='",
        "tokenEnd": "' />"
    },
    "statements": [
        {
            "index": 1,
            "comment": "Step 1: GET login page to extract CSRF token",
            "enabled": True,
            "elementType": "ZestRequest",
            "url": "http://localhost:4280/login.php",
            "method": "GET",
            "headers": "Host: localhost:4280\r\nAccept: text/html\r\n",
            "response": {
                "statusCode": 200,
                "body": ""
            },
            "assertions": [
                {
                    "rootExpression": {
                        "code": 200,
                        "not": False,
                        "elementType": "ZestExpressionStatusCode"
                    },
                    "elementType": "ZestAssertion"
                }
            ],
            "assignments": [
                {
                    "variableName": "user_token",
                    "headerName": "",
                    "location": "BODY",
                    "regex": "user_token' value='([a-f0-9]+)'",
                    "group": 1,
                    "elementType": "ZestAssignRegexDelimiters"
                }
            ]
        },
        {
            "index": 2,
            "comment": "Step 2: POST login with credentials and extracted CSRF token",
            "enabled": True,
            "elementType": "ZestRequest",
            "url": "http://localhost:4280/login.php",
            "method": "POST",
            "headers": "Host: localhost:4280\r\nContent-Type: application/x-www-form-urlencoded\r\nAccept: text/html\r\n",
            "data": "username=admin&password=password&Login=Login&user_token={{user_token}}",
            "followRedirects": True,
            "response": {
                "statusCode": 200,
                "body": ""
            },
            "assertions": [
                {
                    "rootExpression": {
                        "length": 0,
                        "approx": 0,
                        "variableName": "response.body",
                        "regex": "logout.php",
                        "not": False,
                        "elementType": "ZestExpressionRegex"
                    },
                    "elementType": "ZestAssertion"
                }
            ]
        }
    ],
    "authentication": [],
    "index": 0,
    "enabled": True
}


# ============================================================
# Step 2: Print the script for review
# ============================================================

print("=" * 60)
print("DVWA ZEST Authentication Script")
print("=" * 60)
print()
print("What this script does:")
print("  Step 1: GET /login.php -> extract user_token via regex")
print("  Step 2: POST /login.php with credentials + extracted token")
print("  Assert: Response contains 'logout.php' (proves login worked)")
print()
print("ZEST JSON:")
print(json.dumps(dvwa_auth_zest, indent=2))
print()


# ============================================================
# Step 3: Save, load into ZAP, and run
# ============================================================

config = ZapConfig(
    base_url="http://localhost:8080",
    api_key="2qc7td3j4fbhgrlevos8llhnde"
)

print("=" * 60)
print("Loading into ZAP...")
print("=" * 60)

# Save to disk
filepath = save_zest_script("dvwa_auth", dvwa_auth_zest)
print(f"Saved to: {filepath}")

# Load into ZAP
load_result = load_zest_into_zap(config, "dvwa_auth", filepath)
print(f"Load result: {load_result}")

# List scripts to confirm
scripts = list_zap_scripts(config)
script_names = [s.get("name", "unknown") for s in scripts] if isinstance(scripts, list) else scripts
print(f"Scripts in ZAP: {script_names}")

# Run the script
print()
print("Running ZEST auth script against DVWA...")
run_result = run_zest_script(config, "dvwa_auth")
print(f"Run result: {run_result}")

print()
print("=" * 60)
print("Done! If run result is 'OK', the ZEST script successfully")
print("logged into DVWA by handling the CSRF token automatically.")
print("=" * 60)