# core/zap_client.py
"""
ZAP Client - Functions to interact with OWASP ZAP.
Uses the python-owasp-zap-v2.4 library for API communication.

Includes:
- Connection & health checks
- Spider and active scanning
- Alert fetching and summaries
- ZEST script loading and execution
- Authentication context management
"""

import os
import json
import time
import requests
from zapv2 import ZAPv2
from typing import List, Dict, Any, Optional
from core.config import ZapConfig


# ===========================================================================
# Connection & Health
# ===========================================================================

def create_zap_client(cfg: ZapConfig) -> ZAPv2:
    """
    Create a ZAPv2 client instance.

    Args:
        cfg: ZapConfig with base_url and api_key

    Returns:
        ZAPv2 client object
    """
    return ZAPv2(
        apikey=cfg.api_key,
        proxies={
            'http': cfg.base_url,
            'https': cfg.base_url
        }
    )


def zap_healthcheck(cfg: ZapConfig) -> bool:
    """
    Check if ZAP is running and accessible.

    Args:
        cfg: ZapConfig with connection details

    Returns:
        True if ZAP is responding, False otherwise
    """
    try:
        params = {}
        if cfg.api_key:
            params['apikey'] = cfg.api_key

        r = requests.get(
            f"{cfg.base_url}/JSON/core/view/version/",
            params=params,
            timeout=5
        )

        if r.status_code == 200:
            data = r.json()
            version = data.get('version', 'Unknown')
            print(f"Connected to ZAP version: {version}")
            return True
        else:
            print(f"ZAP responded with status code: {r.status_code}")
            return False

    except requests.exceptions.ConnectionError:
        print("Cannot connect to ZAP - is it running?")
        return False
    except requests.exceptions.Timeout:
        print("ZAP connection timed out")
        return False
    except Exception as e:
        print(f"ZAP healthcheck failed: {e}")
        return False


def get_zap_version(cfg: ZapConfig) -> Optional[str]:
    """
    Get the ZAP version string.

    Args:
        cfg: ZapConfig with connection details

    Returns:
        Version string or None if connection failed
    """
    try:
        zap = create_zap_client(cfg)
        return zap.core.version
    except Exception:
        return None


# ===========================================================================
# Scanning - Spider (Crawl)
# ===========================================================================

def start_spider(cfg: ZapConfig, target_url: str) -> str:
    """
    Start ZAP's spider to crawl the target URL.

    Args:
        cfg: ZapConfig with connection details
        target_url: URL to crawl

    Returns:
        Scan ID string
    """
    zap = create_zap_client(cfg)
    print(f"Starting spider on: {target_url}")
    scan_id = zap.spider.scan(target_url)
    return str(scan_id)


def get_spider_progress(cfg: ZapConfig, scan_id: str) -> int:
    """Get spider scan progress percentage (0-100)."""
    zap = create_zap_client(cfg)
    return int(zap.spider.status(scan_id))


def wait_for_spider(cfg: ZapConfig, scan_id: str, poll_interval: int = 5) -> None:
    """Block until the spider scan completes."""
    zap = create_zap_client(cfg)
    while int(zap.spider.status(scan_id)) < 100:
        progress = zap.spider.status(scan_id)
        print(f"Spider progress: {progress}%")
        time.sleep(poll_interval)
    print("Spider scan complete!")


# ===========================================================================
# Scanning - Active Scan
# ===========================================================================

def start_active_scan(cfg: ZapConfig, target_url: str) -> str:
    """
    Start ZAP's active scanner on the target URL.
    WARNING: Only use on targets you have permission to test!

    Args:
        cfg: ZapConfig with connection details
        target_url: URL to actively scan

    Returns:
        Scan ID string
    """
    zap = create_zap_client(cfg)
    print(f"Starting active scan on: {target_url}")
    scan_id = zap.ascan.scan(target_url)
    return str(scan_id)


def get_active_scan_progress(cfg: ZapConfig, scan_id: str) -> int:
    """Get active scan progress percentage (0-100)."""
    zap = create_zap_client(cfg)
    return int(zap.ascan.status(scan_id))


def wait_for_active_scan(cfg: ZapConfig, scan_id: str, poll_interval: int = 10) -> None:
    """Block until the active scan completes."""
    zap = create_zap_client(cfg)
    while int(zap.ascan.status(scan_id)) < 100:
        progress = zap.ascan.status(scan_id)
        print(f"Active scan progress: {progress}%")
        time.sleep(poll_interval)
    print("Active scan complete!")


# ===========================================================================
# Fetching Results
# ===========================================================================

def zap_fetch_alerts(
    cfg: ZapConfig,
    base_url: Optional[str] = None,
    start: int = 0,
    count: int = 100,
    risk_level: Optional[str] = None
) -> List[Dict[str, Any]]:
    """
    Fetch vulnerability alerts from ZAP.

    Args:
        cfg: ZapConfig with connection details
        base_url: (Optional) Filter alerts for a specific target URL
        start: Starting index for pagination
        count: Number of alerts to fetch
        risk_level: (Optional) Filter by risk: "High", "Medium", "Low", "Informational"

    Returns:
        List of alert dictionaries
    """
    zap = create_zap_client(cfg)

    try:
        if base_url:
            alerts = zap.core.alerts(baseurl=base_url, start=start, count=count)
        else:
            alerts = zap.core.alerts(start=start, count=count)

        if risk_level and alerts:
            alerts = [a for a in alerts if a.get('risk', '').lower() == risk_level.lower()]

        print(f"Fetched {len(alerts)} alerts from ZAP")
        return alerts

    except Exception as e:
        print(f"Failed to fetch alerts: {e}")
        return []


def get_alert_summary(cfg: ZapConfig) -> Dict[str, int]:
    """
    Get a count of alerts grouped by risk level.

    Returns:
        Dictionary like {"High": 5, "Medium": 12, "Low": 8, "Informational": 3}
    """
    alerts = zap_fetch_alerts(cfg, count=9999)
    summary = {"High": 0, "Medium": 0, "Low": 0, "Informational": 0}

    for alert in alerts:
        risk = alert.get('risk', 'Informational')
        if risk in summary:
            summary[risk] += 1

    return summary


# ===========================================================================
# Full Scan Workflow
# ===========================================================================

def run_full_scan(cfg: ZapConfig, target_url: str) -> List[Dict[str, Any]]:
    """
    Run a complete scan: spider -> active scan -> fetch alerts.
    WARNING: Only use on targets you have permission to test!
    """
    # Step 1: Spider
    print("=" * 50)
    print("STEP 1: Spidering target...")
    spider_id = start_spider(cfg, target_url)
    wait_for_spider(cfg, spider_id)

    # Step 2: Active Scan
    print("=" * 50)
    print("STEP 2: Running active scan...")
    scan_id = start_active_scan(cfg, target_url)
    wait_for_active_scan(cfg, scan_id)

    # Step 3: Fetch results
    print("=" * 50)
    print("STEP 3: Fetching alerts...")
    alerts = zap_fetch_alerts(cfg, base_url=target_url)

    summary = get_alert_summary(cfg)
    print(f"\nScan Complete!")
    print(f"  High:          {summary['High']}")
    print(f"  Medium:        {summary['Medium']}")
    print(f"  Low:           {summary['Low']}")
    print(f"  Informational: {summary['Informational']}")

    return alerts


# ===========================================================================
# ZEST Script Integration
# ===========================================================================

# Default directory where ZEST scripts are saved for ZAP to access.
# Since ZAP runs on the same Windows machine, local paths work fine.
ZEST_SCRIPTS_DIR = os.path.join(os.path.expanduser("~"), "zap_zest_scripts")


def ensure_zest_dir() -> str:
    """
    Ensure the ZEST scripts directory exists.

    Returns:
        Path to the ZEST scripts directory
    """
    os.makedirs(ZEST_SCRIPTS_DIR, exist_ok=True)
    return ZEST_SCRIPTS_DIR


def save_zest_script(script_name: str, zest_json: Dict[str, Any]) -> str:
    """
    Save a ZEST script as a .zst file on disk so ZAP can load it.

    The file is saved to ~/zap_zest_scripts/ which is accessible
    to ZAP running on the same machine.

    Args:
        script_name: Name for the script (no extension needed)
        zest_json: The ZEST script as a Python dictionary

    Returns:
        Full file path to the saved .zst file
    """
    ensure_zest_dir()

    if not script_name.endswith(".zst"):
        filename = f"{script_name}.zst"
    else:
        filename = script_name

    filepath = os.path.join(ZEST_SCRIPTS_DIR, filename)

    with open(filepath, 'w', encoding='utf-8') as f:
        json.dump(zest_json, f, indent=2)

    print(f"ZEST script saved to: {filepath}")
    return filepath


def load_zest_into_zap(
    cfg: ZapConfig,
    script_name: str,
    filepath: str,
    script_type: str = "standalone"
) -> str:
    """
    Load a ZEST script file into ZAP via the API.

    IMPORTANT: The filepath must be accessible from ZAP's filesystem.
    Since ZAP runs on the same Windows machine, local paths work.

    Verified API method: zap.script.load(scriptname, scripttype,
        scriptengine, filename)
    Engine name for ZEST is "Mozilla Zest".

    Args:
        cfg: ZapConfig with connection details
        script_name: Name to register the script under in ZAP
        filepath: Absolute path to the .zst file on disk
        script_type: "standalone", "authentication", "targeted",
                     "proxy", "httpsender", "sequence"

    Returns:
        ZAP API response string (usually "OK")
    """
    zap = create_zap_client(cfg)

    try:
        result = zap.script.load(
            scriptname=script_name,
            scripttype=script_type,
            scriptengine="Mozilla Zest",
            filename=filepath
        )
        print(f"Loaded ZEST script '{script_name}' into ZAP: {result}")
        return str(result)
    except Exception as e:
        print(f"Failed to load ZEST script: {e}")
        return f"ERROR: {e}"


def run_zest_script(cfg: ZapConfig, script_name: str) -> str:
    """
    Run a standalone ZEST script that has been loaded into ZAP.

    Verified API method: zap.script.run_stand_alone_script(scriptname)

    Args:
        cfg: ZapConfig with connection details
        script_name: Name of the script (as registered in ZAP)

    Returns:
        ZAP API response string
    """
    zap = create_zap_client(cfg)

    try:
        result = zap.script.run_stand_alone_script(script_name)
        print(f"Ran ZEST script '{script_name}': {result}")
        return str(result)
    except Exception as e:
        print(f"Failed to run ZEST script: {e}")
        return f"ERROR: {e}"


def enable_zest_script(cfg: ZapConfig, script_name: str) -> str:
    """
    Enable a ZEST script in ZAP.
    Required for auth/proxy scripts before they take effect.
    """
    zap = create_zap_client(cfg)

    try:
        result = zap.script.enable(script_name)
        print(f"Enabled ZEST script '{script_name}': {result}")
        return str(result)
    except Exception as e:
        print(f"Failed to enable ZEST script: {e}")
        return f"ERROR: {e}"


def list_zap_scripts(cfg: ZapConfig) -> List[Dict[str, Any]]:
    """List all scripts currently loaded in ZAP."""
    zap = create_zap_client(cfg)

    try:
        scripts = zap.script.list_scripts
        return scripts if isinstance(scripts, list) else []
    except Exception as e:
        print(f"Failed to list scripts: {e}")
        return []


def remove_zest_script(cfg: ZapConfig, script_name: str) -> str:
    """Remove a script from ZAP."""
    zap = create_zap_client(cfg)

    try:
        result = zap.script.remove(script_name)
        print(f"Removed script '{script_name}': {result}")
        return str(result)
    except Exception as e:
        print(f"Failed to remove script: {e}")
        return f"ERROR: {e}"


def zest_full_workflow(
    cfg: ZapConfig,
    script_name: str,
    zest_json: Dict[str, Any],
    script_type: str = "standalone"
) -> str:
    """
    Complete ZEST workflow: save to disk -> load into ZAP -> execute.

    This is the main function your LLM integration will call.
    The AI generates the zest_json, and this function handles
    getting it into ZAP and running it.

    Args:
        cfg: ZapConfig with connection details
        script_name: Name for the script
        zest_json: ZEST script as a Python dictionary (from AI or manual)
        script_type: Type of script (default "standalone")

    Returns:
        ZAP API response from execution
    """
    print(f"\n{'=' * 50}")
    print(f"ZEST Workflow: {script_name}")
    print(f"{'=' * 50}")

    # Step 1: Save to disk
    filepath = save_zest_script(script_name, zest_json)

    # Step 2: Load into ZAP
    load_result = load_zest_into_zap(cfg, script_name, filepath, script_type)
    if "ERROR" in load_result:
        return load_result

    # Step 3: Enable if needed (auth/proxy scripts need enabling)
    if script_type != "standalone":
        enable_zest_script(cfg, script_name)

    # Step 4: Run if standalone
    if script_type == "standalone":
        result = run_zest_script(cfg, script_name)
        return result

    return load_result


# ===========================================================================
# Authentication Context Management
# ===========================================================================

def create_context(cfg: ZapConfig, context_name: str) -> str:
    """
    Create a new context in ZAP for scoping and authentication.

    Args:
        cfg: ZapConfig with connection details
        context_name: Name for the context

    Returns:
        Context ID string
    """
    zap = create_zap_client(cfg)

    try:
        context_id = zap.context.new_context(context_name)
        print(f"Created context '{context_name}' with ID: {context_id}")
        return str(context_id)
    except Exception as e:
        print(f"Failed to create context: {e}")
        return f"ERROR: {e}"


def add_url_to_context(cfg: ZapConfig, context_name: str, url_regex: str) -> str:
    """
    Include a URL pattern in a context's scope.

    Args:
        cfg: ZapConfig with connection details
        context_name: Name of the context
        url_regex: Regex for URLs to include (e.g., "http://localhost/dvwa.*")

    Returns:
        ZAP API response string
    """
    zap = create_zap_client(cfg)

    try:
        result = zap.context.include_in_context(context_name, url_regex)
        print(f"Added '{url_regex}' to context '{context_name}': {result}")
        return str(result)
    except Exception as e:
        print(f"Failed to add URL to context: {e}")
        return f"ERROR: {e}"


def set_form_auth(
    cfg: ZapConfig,
    context_id: str,
    login_url: str,
    login_body: str,
    logged_in_indicator: str = "",
    logged_out_indicator: str = ""
) -> str:
    """
    Configure form-based authentication for a context.

    Args:
        cfg: ZapConfig with connection details
        context_id: ID of the context
        login_url: The login form's action URL
        login_body: POST body with {%username%} and {%password%} placeholders
        logged_in_indicator: Regex when logged in (e.g., "Logout")
        logged_out_indicator: Regex when logged out (e.g., "Login")

    Returns:
        ZAP API response string
    """
    zap = create_zap_client(cfg)

    try:
        auth_params = f"loginUrl={login_url}&loginRequestData={login_body}"
        result = zap.authentication.set_authentication_method(
            contextid=context_id,
            authmethodname="formBasedAuthentication",
            authmethodconfigparams=auth_params
        )
        print(f"Set form auth for context {context_id}: {result}")

        if logged_in_indicator:
            zap.authentication.set_logged_in_indicator(
                contextid=context_id,
                loggedinindicatorregex=logged_in_indicator
            )

        if logged_out_indicator:
            zap.authentication.set_logged_out_indicator(
                contextid=context_id,
                loggedoutindicatorregex=logged_out_indicator
            )

        return str(result)

    except Exception as e:
        print(f"Failed to set form auth: {e}")
        return f"ERROR: {e}"


def set_script_auth(
    cfg: ZapConfig,
    context_id: str,
    script_name: str
) -> str:
    """
    Configure script-based authentication using a loaded ZEST script.
    Use when form-based auth isn't enough (CSRF tokens, multi-step, OAuth).

    Args:
        cfg: ZapConfig with connection details
        context_id: ID of the context
        script_name: Name of the auth ZEST script (must be loaded first)

    Returns:
        ZAP API response string
    """
    zap = create_zap_client(cfg)

    try:
        result = zap.authentication.set_authentication_method(
            contextid=context_id,
            authmethodname="scriptBasedAuthentication",
            authmethodconfigparams=f"scriptName={script_name}"
        )
        print(f"Set script auth for context {context_id}: {result}")
        return str(result)
    except Exception as e:
        print(f"Failed to set script auth: {e}")
        return f"ERROR: {e}"


def create_user(
    cfg: ZapConfig,
    context_id: str,
    username: str,
    credentials: str
) -> str:
    """
    Create a user in a ZAP context for authenticated scanning.

    Args:
        cfg: ZapConfig with connection details
        context_id: ID of the context
        username: Display name for the user
        credentials: e.g., "username=admin&password=password"

    Returns:
        User ID string
    """
    zap = create_zap_client(cfg)

    try:
        user_id = zap.users.new_user(context_id, username)
        print(f"Created user '{username}' with ID: {user_id}")

        zap.users.set_authentication_credentials(
            contextid=context_id,
            userid=user_id,
            authcredentialsconfigparams=credentials
        )

        zap.users.set_user_enabled(
            contextid=context_id,
            userid=user_id,
            enabled=True
        )

        return str(user_id)

    except Exception as e:
        print(f"Failed to create user: {e}")
        return f"ERROR: {e}"


def spider_as_user(
    cfg: ZapConfig,
    context_id: str,
    user_id: str,
    target_url: str
) -> str:
    """
    Run the spider as an authenticated user.

    Returns:
        Scan ID string
    """
    zap = create_zap_client(cfg)

    try:
        scan_id = zap.spider.scan_as_user(
            contextid=context_id,
            userid=user_id,
            url=target_url,
            subtreeonly=True
        )
        print(f"Started authenticated spider: {scan_id}")
        return str(scan_id)
    except Exception as e:
        print(f"Failed to start authenticated spider: {e}")
        return f"ERROR: {e}"


def import_context(cfg: ZapConfig, context_file_path: str) -> str:
    """
    Import a previously exported ZAP context file (.context).
    Useful when you've configured auth in ZAP GUI and exported it.

    Returns:
        Context ID string
    """
    zap = create_zap_client(cfg)

    try:
        context_id = zap.context.import_context(context_file_path)
        print(f"Imported context from '{context_file_path}': ID {context_id}")
        return str(context_id)
    except Exception as e:
        print(f"Failed to import context: {e}")
        return f"ERROR: {e}"


# ===========================================================================
# Example ZEST Templates (for testing and AI reference)
# ===========================================================================

def get_example_zest_request(target_url: str) -> Dict[str, Any]:
    """
    Generate a simple ZEST script that makes a GET request.
    Use this to test that the ZEST pipeline (save -> load -> run) works.
    """
    return {
        "about": "This is a Zest script. For more details about Zest visit https://developer.mozilla.org/en-US/docs/Zest",
        "zestVersion": "0.8",
        "title": "Example GET Request",
        "description": "Simple ZEST script to test the pipeline",
        "prefix": target_url,
        "type": "StandAlone",
        "parameters": {
            "tokenStart": "{{",
            "tokenEnd": "}}",
            "tokens": {},
            "elementType": "ZestVariables"
        },
        "statements": [
            {
                "url": target_url,
                "data": "",
                "method": "GET",
                "headers": "User-Agent: Mozilla/5.0\nAccept: text/html\n",
                "assertions": [],
                "index": 1,
                "enabled": True,
                "elementType": "ZestRequest"
            }
        ],
        "authentication": [],
        "index": 0,
        "enabled": True,
        "elementType": "ZestScript"
    }


def get_example_zest_xss_test(target_url: str, param_name: str) -> Dict[str, Any]:
    """
    Generate a ZEST script that tests a parameter for XSS.
    This demonstrates the kind of script your AI would generate.

    Args:
        target_url: URL with the vulnerable parameter
        param_name: Name of the parameter to test
    """
    xss_payload = "<script>alert('XSS')</script>"

    return {
        "about": "This is a Zest script. For more details about Zest visit https://developer.mozilla.org/en-US/docs/Zest",
        "zestVersion": "0.8",
        "title": f"XSS Test - {param_name}",
        "description": f"AI-generated XSS test for parameter '{param_name}'",
        "prefix": target_url,
        "type": "StandAlone",
        "parameters": {
            "tokenStart": "{{",
            "tokenEnd": "}}",
            "tokens": {
                "target": target_url,
                "payload": xss_payload
            },
            "elementType": "ZestVariables"
        },
        "statements": [
            {
                "url": target_url,
                "data": f"{param_name}={xss_payload}",
                "method": "POST",
                "headers": (
                    "User-Agent: Mozilla/5.0\n"
                    "Content-Type: application/x-www-form-urlencoded\n"
                    "Accept: text/html\n"
                ),
                "assertions": [
                    {
                        "rootExpression": {
                            "value": xss_payload,
                            "variableName": "response.body",
                            "not": False,
                            "elementType": "ZestExpressionStringContains"
                        },
                        "elementType": "ZestAssertion"
                    }
                ],
                "index": 1,
                "enabled": True,
                "elementType": "ZestRequest"
            }
        ],
        "authentication": [],
        "index": 0,
        "enabled": True,
        "elementType": "ZestScript"
    }


# ===========================================================================
# Test when run directly
# ===========================================================================

if __name__ == "__main__":
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).parent.parent))
    from core.config import ZapConfig

    API_KEY = "2qc7td3j4fbhgrlevos8llhnde"

    config = ZapConfig(
        base_url="http://localhost:8080",
        api_key=API_KEY
    )

    print("=" * 60)
    print("ZAP Client Integration Test")
    print("=" * 60)

    # Test 1: Health check
    print("\n[Test 1] Health check...")
    healthy = zap_healthcheck(config)
    print(f"  Result: {'PASS' if healthy else 'FAIL'}")

    if not healthy:
        print("\nZAP is not running. Start ZAP and try again.")
        sys.exit(1)

    # Test 2: Get version
    print("\n[Test 2] Get version...")
    version = get_zap_version(config)
    print(f"  ZAP Version: {version}")

    # Test 3: Fetch existing alerts
    print("\n[Test 3] Fetch existing alerts...")
    alerts = zap_fetch_alerts(config)
    print(f"  Found {len(alerts)} existing alerts")

    # Test 4: Alert summary
    print("\n[Test 4] Alert summary...")
    summary = get_alert_summary(config)
    for risk, count in summary.items():
        print(f"  {risk}: {count}")

    # Test 5: ZEST script pipeline
    print("\n[Test 5] ZEST script pipeline...")
    print("  Creating example ZEST script...")
    example_zest = get_example_zest_request("http://testphp.vulnweb.com/")
    filepath = save_zest_script("test_example", example_zest)
    print(f"  Saved to: {filepath}")

    print("  Loading into ZAP...")
    load_result = load_zest_into_zap(config, "test_example", filepath)
    print(f"  Load result: {load_result}")

    print("  Listing scripts in ZAP...")
    scripts = list_zap_scripts(config)
    print(f"  Found {len(scripts)} scripts")

    print("  Running standalone script...")
    run_result = run_zest_script(config, "test_example")
    print(f"  Run result: {run_result}")

    # Cleanup
    print("  Cleaning up...")
    remove_zest_script(config, "test_example")

    print("\n" + "=" * 60)
    print("All tests complete!")
    print("=" * 60)