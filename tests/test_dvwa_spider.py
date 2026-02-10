"""
Spider DVWA using the authenticated session from the ZEST auth script.
Run from project root: python test_dvwa_spider.py
"""

import time
from core.config import ZapConfig
from core.zap_client import create_zap_client, run_zest_script

config = ZapConfig(
    base_url="http://localhost:8080",
    api_key="2qc7td3j4fbhgrlevos8llhnde"
)
zap = create_zap_client(config)

# Step 1: Run ZEST auth to get a session
print("Step 1: Running ZEST auth...")
run_result = run_zest_script(config, "dvwa_auth")
print(f"Auth result: {run_result}")

# Step 2: Get the active session info
print("\nStep 2: Checking session...")
sessions = zap.httpsessions.sessions("localhost:4280")
print(f"Sessions: {sessions}")

# Step 3: Access key DVWA pages through ZAP to seed the spider
print("\nStep 3: Seeding DVWA pages through ZAP...")
seed_pages = [
    "http://localhost:4280/index.php",
    "http://localhost:4280/vulnerabilities/sqli/",
    "http://localhost:4280/vulnerabilities/xss_r/",
    "http://localhost:4280/vulnerabilities/xss_s/",
    "http://localhost:4280/vulnerabilities/exec/",
    "http://localhost:4280/vulnerabilities/fi/",
    "http://localhost:4280/vulnerabilities/upload/",
    "http://localhost:4280/vulnerabilities/brute/",
    "http://localhost:4280/vulnerabilities/csrf/",
    "http://localhost:4280/security.php",
    "http://localhost:4280/about.php",
]

for page in seed_pages:
    try:
        zap.urlopen(page)
        print(f"  Accessed: {page}")
    except Exception as e:
        print(f"  Failed: {page} - {e}")

time.sleep(2)

# Step 4: Spider from index
print("\nStep 4: Starting spider...")
scan_id = zap.spider.scan("http://localhost:4280", recurse=True)
print(f"Spider scan ID: {scan_id}")

while int(zap.spider.status(scan_id)) < 100:
    progress = zap.spider.status(scan_id)
    print(f"  Progress: {progress}%")
    time.sleep(3)

print("Spider complete!")

# Step 5: Show results
results = zap.spider.results(scan_id)
print(f"\nFound {len(results)} total URLs")

# Filter interesting pages
vuln_pages = [u for u in sorted(results) if "vulnerabilities" in u or "security" in u or "index" in u or "about" in u or "setup" in u or "logout" in u]
print(f"\nVulnerability/App pages ({len(vuln_pages)}):")
for url in vuln_pages:
    print(f"  {url}")

# Show all other non-static pages
other_pages = [u for u in sorted(results) if u not in vuln_pages and not any(ext in u for ext in [".css", ".js", ".png", ".gif", ".ico", "?C="])]
print(f"\nOther pages ({len(other_pages)}):")
for url in other_pages:
    print(f"  {url}")