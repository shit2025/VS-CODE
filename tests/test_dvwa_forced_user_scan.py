"""
DVWA Authenticated Scan - Using Forced User Mode

The key problem: ZAP's active scanner needs to re-authenticate on every request
because DVWA invalidates sessions. We solve this by:
1. Setting up ZAP's authentication context properly
2. Enabling "forced user" mode so every request goes through as that user
3. Then running the active scan

Run from project root: python test_dvwa_forced_user_scan.py
"""

import time
import re
import requests
from core.config import ZapConfig
from core.zap_client import create_zap_client

config = ZapConfig(
    base_url="http://localhost:8080",
    api_key="2qc7td3j4fbhgrlevos8llhnde"
)
zap = create_zap_client(config)

TARGET = "http://localhost:4280"
API_KEY = "2qc7td3j4fbhgrlevos8llhnde"
ZAP_BASE = "http://localhost:8080"


def zap_api(endpoint, params=None):
    """Direct ZAP API call for operations not in the Python library."""
    if params is None:
        params = {}
    params["apikey"] = API_KEY
    url = f"{ZAP_BASE}{endpoint}"
    resp = requests.get(url, params=params)
    return resp.json()


# ============================================================
# Step 1: Clean up old contexts
# ============================================================
print("=" * 60)
print("Step 1: Setting up fresh context...")
print("=" * 60)

# Remove old DVWA contexts
for name in ["DVWA", "DVWA2", "DVWA_Scan"]:
    try:
        zap.context.remove_context(name)
        print(f"  Removed old context: {name}")
    except:
        pass

# Create new context
ctx_id = zap.context.new_context("DVWA_Scan")
print(f"  Created context DVWA_Scan: ID={ctx_id}")

# Add URL pattern
zap.context.include_in_context("DVWA_Scan", "http://localhost:4280.*")
print("  Added URL pattern")

# Exclude logout to prevent ZAP from accidentally logging out
zap.context.exclude_from_context("DVWA_Scan", "http://localhost:4280/logout.php")
print("  Excluded logout.php")


# ============================================================
# Step 2: Configure authentication
# ============================================================
print("\n" + "=" * 60)
print("Step 2: Configuring authentication...")
print("=" * 60)

# Set form-based auth
# DVWA login needs: username, password, Login button, and user_token (CSRF)
# We need to tell ZAP about the login URL and the POST body format
auth_params = (
    "loginUrl=http://localhost:4280/login.php&"
    "loginRequestData=username%3D%7B%25username%25%7D%26"
    "password%3D%7B%25password%25%7D%26"
    "Login%3DLogin%26"
    "user_token%3D%7B%25user_token%25%7D"
)

zap.authentication.set_authentication_method(
    ctx_id, "formBasedAuthentication", auth_params
)
print("  Set form-based authentication")

# Set logged-in indicator
zap.authentication.set_logged_in_indicator(ctx_id, "\\Qlogout.php\\E")
print("  Set logged-in indicator: logout.php")

# Set logged-out indicator
zap.authentication.set_logged_out_indicator(ctx_id, "\\Qlogin.php\\E")
print("  Set logged-out indicator: login.php")


# ============================================================
# Step 3: Create user
# ============================================================
print("\n" + "=" * 60)
print("Step 3: Creating user...")
print("=" * 60)

user_id = zap.users.new_user(ctx_id, "admin")
print(f"  Created user: ID={user_id}")

zap.users.set_authentication_credentials(
    ctx_id, user_id,
    "username=admin&password=password"
)
print("  Set credentials")

zap.users.set_user_enabled(ctx_id, user_id, True)
print("  Enabled user")


# ============================================================
# Step 4: Enable forced user mode
# ============================================================
print("\n" + "=" * 60)
print("Step 4: Enabling forced user mode...")
print("=" * 60)

zap.forcedUser.set_forced_user(ctx_id, user_id)
print(f"  Set forced user: context={ctx_id}, user={user_id}")

zap.forcedUser.set_forced_user_mode_enabled(True)
print("  Forced user mode ENABLED")
print("  (Every request ZAP makes will now auto-authenticate)")


# ============================================================
# Step 5: Access vulnerability pages
# ============================================================
print("\n" + "=" * 60)
print("Step 5: Accessing vulnerability pages as authenticated user...")
print("=" * 60)

vuln_pages = [
    "/vulnerabilities/sqli/?id=1&Submit=Submit",
    "/vulnerabilities/xss_r/?name=test",
    "/vulnerabilities/exec/",
    "/vulnerabilities/xss_s/",
    "/vulnerabilities/fi/?page=include.php",
    "/vulnerabilities/brute/",
    "/vulnerabilities/sqli_blind/?id=1&Submit=Submit",
]

for page in vuln_pages:
    url = TARGET + page
    resp = zap.urlopen(url)
    if resp and "logout.php" in resp:
        print(f"  AUTHENTICATED: {page}")
    elif resp and "login.php" in resp and "logout.php" not in resp:
        print(f"  NOT AUTHENTICATED: {page}")
    else:
        print(f"  Accessed: {page}")

time.sleep(3)


# ============================================================
# Step 6: Spider as user
# ============================================================
print("\n" + "=" * 60)
print("Step 6: Spidering as authenticated user...")
print("=" * 60)

scan_id = zap.spider.scan_as_user(ctx_id, user_id, TARGET, recurse=True)
print(f"  Spider scan ID: {scan_id}")

while int(zap.spider.status(scan_id)) < 100:
    print(f"  Spider progress: {zap.spider.status(scan_id)}%")
    time.sleep(3)

results = zap.spider.results(scan_id)
vuln_urls = [u for u in results if "vulnerabilities" in u]
print(f"  Spider complete! {len(results)} URLs ({len(vuln_urls)} vulnerability pages)")


# ============================================================
# Step 7: Active scan as user
# ============================================================
print("\n" + "=" * 60)
print("Step 7: Running active scan as authenticated user...")
print("This WILL take several minutes. ZAP is testing every form.")
print("=" * 60)

alerts_before = len(zap.core.alerts())

scan_id = zap.ascan.scan_as_user(TARGET, ctx_id, user_id, recurse=True)
print(f"  Active scan ID: {scan_id}")

last_count = 0
while int(zap.ascan.status(scan_id)) < 100:
    progress = int(zap.ascan.status(scan_id))
    current_alerts = len(zap.core.alerts())
    new = current_alerts - alerts_before
    if new != last_count:
        print(f"  Progress: {progress}% | New alerts: {new}")
        last_count = new
    else:
        print(f"  Progress: {progress}%")
    time.sleep(15)

print("  Active scan complete!")


# ============================================================
# Step 8: Results
# ============================================================
print("\n" + "=" * 60)
print("RESULTS")
print("=" * 60)

all_alerts = zap.core.alerts()
print(f"\nTotal alerts: {len(all_alerts)}")
print(f"New alerts from this scan: {len(all_alerts) - alerts_before}")

# Filter to vulnerability pages only
vuln_alerts = [a for a in all_alerts if "vulnerabilities" in a.get("url", "")]

high = [a for a in vuln_alerts if a.get("risk") == "High"]
medium = [a for a in vuln_alerts if a.get("risk") == "Medium"]
low = [a for a in vuln_alerts if a.get("risk") == "Low"]

print(f"\nVulnerability page findings:")
print(f"  HIGH: {len(high)}")
print(f"  MEDIUM: {len(medium)}")
print(f"  LOW: {len(low)}")

if high:
    print("\n" + "=" * 60)
    print("HIGH RISK VULNERABILITIES FOUND")
    print("=" * 60)
    seen = set()
    for a in high:
        key = a.get("alert", "") + "|" + a.get("param", "")
        if key not in seen:
            seen.add(key)
            print(f"\n  VULNERABILITY: {a.get('alert')}")
            print(f"  URL: {a.get('url')}")
            print(f"  Parameter: {a.get('param', 'N/A')}")
            print(f"  Attack: {str(a.get('attack', 'N/A'))[:100]}")
            print(f"  Evidence: {str(a.get('evidence', 'N/A'))[:100]}")
            print(f"  CWE: {a.get('cweid', 'N/A')}")

if medium:
    print(f"\n--- MEDIUM RISK ({len(medium)}) ---")
    seen = set()
    for a in medium:
        key = a.get("alert", "") + "|" + a.get("url", "")
        if key not in seen:
            seen.add(key)
            name = a.get("alert", "")
            url = a.get("url", "")
            if "vulnerabilities/" in url:
                print(f"  {name} -> {url}")

# Disable forced user mode
zap.forcedUser.set_forced_user_mode_enabled(False)
print("\n  Forced user mode disabled.")

print("\n" + "=" * 60)
print("Done!")
print("=" * 60)