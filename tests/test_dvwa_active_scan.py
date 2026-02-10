"""
DVWA Active Scan - Full Pipeline

1. Authenticate via ZEST script
2. Spider to discover pages
3. Active scan to find vulnerabilities
4. Display results

Run from project root: python test_dvwa_active_scan.py
"""

import time
from core.config import ZapConfig
from core.zap_client import (
    create_zap_client,
    run_zest_script,
    zap_fetch_alerts,
    get_alert_summary
)

config = ZapConfig(
    base_url="http://localhost:8080",
    api_key="2qc7td3j4fbhgrlevos8llhnde"
)
zap = create_zap_client(config)

TARGET = "http://localhost:4280"

# ============================================================
# Step 1: Authenticate
# ============================================================
print("=" * 60)
print("Step 1: Authenticating via ZEST script...")
print("=" * 60)
auth_result = run_zest_script(config, "dvwa_auth")
print(f"Auth result: {auth_result}")

# ============================================================
# Step 2: Seed vulnerability pages
# ============================================================
print("\n" + "=" * 60)
print("Step 2: Seeding DVWA vulnerability pages...")
print("=" * 60)

seed_pages = [
    TARGET + "/index.php",
    TARGET + "/vulnerabilities/sqli/",
    TARGET + "/vulnerabilities/sqli_blind/",
    TARGET + "/vulnerabilities/xss_r/",
    TARGET + "/vulnerabilities/xss_s/",
    TARGET + "/vulnerabilities/xss_d/",
    TARGET + "/vulnerabilities/exec/",
    TARGET + "/vulnerabilities/fi/",
    TARGET + "/vulnerabilities/upload/",
    TARGET + "/vulnerabilities/brute/",
    TARGET + "/vulnerabilities/csrf/",
    TARGET + "/vulnerabilities/captcha/",
    TARGET + "/vulnerabilities/weak_id/",
    TARGET + "/vulnerabilities/javascript/",
    TARGET + "/vulnerabilities/csp/",
    TARGET + "/security.php",
]

for page in seed_pages:
    try:
        zap.urlopen(page)
        print(f"  Seeded: {page}")
    except Exception as e:
        print(f"  Failed: {page} - {e}")

time.sleep(2)

# ============================================================
# Step 3: Spider
# ============================================================
print("\n" + "=" * 60)
print("Step 3: Spidering DVWA...")
print("=" * 60)

scan_id = zap.spider.scan(TARGET, recurse=True)
print(f"Spider scan ID: {scan_id}")

while int(zap.spider.status(scan_id)) < 100:
    print(f"  Spider progress: {zap.spider.status(scan_id)}%")
    time.sleep(3)

results = zap.spider.results(scan_id)
vuln_urls = [u for u in results if "vulnerabilities" in u]
print(f"Spider complete! Found {len(results)} URLs ({len(vuln_urls)} vulnerability pages)")

# ============================================================
# Step 4: Active Scan
# ============================================================
print("\n" + "=" * 60)
print("Step 4: Running Active Scan (this will take a few minutes)...")
print("=" * 60)

# Scan just the vulnerability pages for faster results
scan_id = zap.ascan.scan(TARGET, recurse=True)
print(f"Active scan ID: {scan_id}")

last_progress = -1
while int(zap.ascan.status(scan_id)) < 100:
    progress = int(zap.ascan.status(scan_id))
    if progress != last_progress:
        # Show current alert count during scan
        alerts = zap_fetch_alerts(config)
        print(f"  Scan progress: {progress}% | Alerts found so far: {len(alerts)}")
        last_progress = progress
    time.sleep(10)

print("Active scan complete!")

# ============================================================
# Step 5: Results
# ============================================================
print("\n" + "=" * 60)
print("Step 5: RESULTS")
print("=" * 60)

# Summary
summary = get_alert_summary(config)
print("\nAlert Summary:")
for risk, count in summary.items():
    print(f"  {risk}: {count}")

# Detailed alerts
alerts = zap_fetch_alerts(config)
print(f"\nTotal alerts: {len(alerts)}")

# Group by risk level
high_alerts = [a for a in alerts if a.get("risk") == "High"]
medium_alerts = [a for a in alerts if a.get("risk") == "Medium"]
low_alerts = [a for a in alerts if a.get("risk") == "Low"]
info_alerts = [a for a in alerts if a.get("risk") == "Informational"]

if high_alerts:
    print(f"\n--- HIGH RISK ({len(high_alerts)}) ---")
    seen = set()
    for a in high_alerts:
        key = a.get("alert", "") + a.get("url", "")
        if key not in seen:
            seen.add(key)
            print(f"  [{a.get('alert')}]")
            print(f"    URL: {a.get('url')}")
            print(f"    Parameter: {a.get('param', 'N/A')}")
            print(f"    CWE: {a.get('cweid', 'N/A')}")
            print()

if medium_alerts:
    print(f"\n--- MEDIUM RISK ({len(medium_alerts)}) ---")
    seen = set()
    for a in medium_alerts:
        key = a.get("alert", "") + a.get("url", "")
        if key not in seen:
            seen.add(key)
            print(f"  [{a.get('alert')}]")
            print(f"    URL: {a.get('url')}")
            print(f"    Parameter: {a.get('param', 'N/A')}")
            print()

if low_alerts:
    print(f"\n--- LOW RISK ({len(low_alerts)}) ---")
    seen = set()
    for a in low_alerts:
        name = a.get("alert", "")
        if name not in seen:
            seen.add(name)
            print(f"  [{name}]")

print("\n" + "=" * 60)
print("Scan complete! These are the vulnerabilities ZAP found in DVWA.")
print("Next step: Feed these to your LLM for triage and remediation.")
print("=" * 60)