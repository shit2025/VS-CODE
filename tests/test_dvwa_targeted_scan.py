"""
DVWA Targeted Active Scan

Instead of scanning the whole site, we target specific vulnerability pages.
This ensures we're actually testing the vulnerable forms.

Run from project root: python test_dvwa_targeted_scan.py
"""

import time
from core.config import ZapConfig
from core.zap_client import create_zap_client, run_zest_script

config = ZapConfig(
    base_url="http://localhost:8080",
    api_key="2qc7td3j4fbhgrlevos8llhnde"
)
zap = create_zap_client(config)

TARGET = "http://localhost:4280"

# ============================================================
# Step 1: Authenticate and access vuln pages
# ============================================================
print("=" * 60)
print("Step 1: Authenticating and accessing vulnerability pages...")
print("=" * 60)

# Run ZEST auth
run_zest_script(config, "dvwa_auth")
print("Authenticated via ZEST")

# Access each vulnerability page so ZAP has them in its site tree
vuln_pages = [
    "/vulnerabilities/sqli/?id=1&Submit=Submit",
    "/vulnerabilities/xss_r/?name=test",
    "/vulnerabilities/exec/",
    "/vulnerabilities/xss_s/",
    "/vulnerabilities/fi/?page=include.php",
    "/vulnerabilities/sqli_blind/?id=1&Submit=Submit",
    "/vulnerabilities/brute/",
]

for page in vuln_pages:
    url = TARGET + page
    try:
        resp = zap.urlopen(url)
        # Check if we got redirected to login (auth failed)
        if "login.php" in str(resp)[:500]:
            print(f"  NOT AUTHENTICATED: {page}")
        else:
            print(f"  Accessed (authenticated): {page}")
    except Exception as e:
        print(f"  Failed: {page} - {e}")

time.sleep(2)

# ============================================================
# Step 2: Check what ZAP sees in its site tree
# ============================================================
print("\n" + "=" * 60)
print("Step 2: Checking ZAP site tree...")
print("=" * 60)

# Get all URLs ZAP knows about
all_urls = zap.core.urls()
vuln_urls = [u for u in all_urls if "vulnerabilities" in u]
print(f"Total URLs in ZAP: {len(all_urls)}")
print(f"Vulnerability URLs: {len(vuln_urls)}")
for u in sorted(vuln_urls):
    print(f"  {u}")

# ============================================================
# Step 3: Active scan on specific vulnerability URLs
# ============================================================
print("\n" + "=" * 60)
print("Step 3: Running targeted active scans...")
print("=" * 60)

# Record alerts before scan
alerts_before = len(zap.core.alerts())

targets = [
    TARGET + "/vulnerabilities/sqli/",
    TARGET + "/vulnerabilities/xss_r/",
    TARGET + "/vulnerabilities/exec/",
    TARGET + "/vulnerabilities/xss_s/",
]

scan_ids = []
for target_url in targets:
    print(f"\n  Scanning: {target_url}")
    try:
        scan_id = zap.ascan.scan(target_url, recurse=False)
        print(f"  Scan ID: {scan_id}")
        scan_ids.append(scan_id)

        # Wait for this scan to complete
        while int(zap.ascan.status(scan_id)) < 100:
            progress = zap.ascan.status(scan_id)
            alerts_now = len(zap.core.alerts())
            new_alerts = alerts_now - alerts_before
            print(f"    Progress: {progress}% | New alerts: {new_alerts}")
            time.sleep(10)

        print(f"  Scan complete for {target_url}")
    except Exception as e:
        print(f"  Error scanning {target_url}: {e}")

# ============================================================
# Step 4: Results
# ============================================================
print("\n" + "=" * 60)
print("Step 4: RESULTS")
print("=" * 60)

# Get all alerts
all_alerts = zap.core.alerts()
alerts_after = len(all_alerts)
print(f"\nAlerts before scan: {alerts_before}")
print(f"Alerts after scan: {alerts_after}")
print(f"New alerts found: {alerts_after - alerts_before}")

# Filter to only vulnerability page alerts
vuln_alerts = [a for a in all_alerts if "vulnerabilities" in a.get("url", "")]

# Group by risk
high = [a for a in vuln_alerts if a.get("risk") == "High"]
medium = [a for a in vuln_alerts if a.get("risk") == "Medium"]
low = [a for a in vuln_alerts if a.get("risk") == "Low"]

print(f"\nVulnerability page alerts: {len(vuln_alerts)}")
print(f"  High: {len(high)}")
print(f"  Medium: {len(medium)}")
print(f"  Low: {len(low)}")

if high:
    print("\n--- HIGH RISK FINDINGS ---")
    seen = set()
    for a in high:
        key = a.get("alert", "") + "|" + a.get("url", "") + "|" + a.get("param", "")
        if key not in seen:
            seen.add(key)
            print(f"\n  VULNERABILITY: {a.get('alert')}")
            print(f"  URL: {a.get('url')}")
            print(f"  Parameter: {a.get('param', 'N/A')}")
            print(f"  Evidence: {a.get('evidence', 'N/A')[:100]}")
            print(f"  CWE ID: {a.get('cweid', 'N/A')}")
            print(f"  Description: {a.get('description', 'N/A')[:150]}")

if medium:
    print("\n--- MEDIUM RISK FINDINGS ---")
    seen = set()
    for a in medium:
        key = a.get("alert", "") + "|" + a.get("url", "")
        if key not in seen:
            seen.add(key)
            print(f"\n  VULNERABILITY: {a.get('alert')}")
            print(f"  URL: {a.get('url')}")
            print(f"  Parameter: {a.get('param', 'N/A')}")

if not high and not medium:
    print("\nNo High or Medium findings on vulnerability pages.")
    print("This likely means the active scanner is not authenticated.")
    print("The forms require a valid session to submit.")

print("\n" + "=" * 60)
print("Done!")
print("=" * 60)