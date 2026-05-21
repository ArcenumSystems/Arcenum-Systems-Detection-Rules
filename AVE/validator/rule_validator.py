"""
Arcenum Validation Engine (AVE)
Stage 4: Rule Fire Validator
Checks if detection rules actually fired after emulation.
Supports: Splunk, Sentinel, Elastic (mock + real API modes)
Author: Pradhyumna Ghogare / Arcenum Systems
"""

import json
import time
import random
from pathlib import Path
from datetime import datetime, timedelta
from typing import Optional
import sys

sys.path.append(str(Path(__file__).parent.parent))


# ── Validation Result ─────────────────────────────────────────────────────────

class ValidationResult:
    PASS = "PASS"
    FAIL = "FAIL"
    GAP  = "GAP"       # Rule doesn't exist for this platform
    SKIP = "SKIP"      # Could not check (API error, no creds)

    def __init__(self, rule_id, technique_id, platform, status,
                 alert_count=0, alert_details=None, reason=""):
        self.rule_id       = rule_id
        self.technique_id  = technique_id
        self.platform      = platform
        self.status        = status
        self.alert_count   = alert_count
        self.alert_details = alert_details or []
        self.reason        = reason
        self.timestamp     = datetime.now().isoformat()

    def to_dict(self):
        return {
            "rule_id":       self.rule_id,
            "technique_id":  self.technique_id,
            "platform":      self.platform,
            "status":        self.status,
            "alert_count":   self.alert_count,
            "alert_details": self.alert_details,
            "reason":        self.reason,
            "timestamp":     self.timestamp
        }


# ── Platform Validators ───────────────────────────────────────────────────────

class SplunkValidator:
    """
    Validates rules against Splunk REST API.
    Falls back to mock mode if no credentials provided.
    """

    def __init__(self, host=None, port=8089, token=None, mock=True):
        self.host  = host
        self.port  = port
        self.token = token
        self.mock  = mock or not (host and token)
        if self.mock:
            print("[SPLUNK] Running in MOCK mode — no real API call")

    def check_alert(self, rule_id: str, technique_id: str,
                    lookback_minutes: int = 15) -> ValidationResult:
        if self.mock:
            return self._mock_check(rule_id, technique_id)
        return self._real_check(rule_id, technique_id, lookback_minutes)

    def _mock_check(self, rule_id, technique_id) -> ValidationResult:
        """
        Mock validator — simulates SIEM response.
        In real deployment, replace with actual Splunk REST API call.
        """
        # Simulate: 70% pass rate for demo
        fired = random.random() > 0.3
        if fired:
            alert_count = random.randint(1, 5)
            return ValidationResult(
                rule_id, technique_id, "splunk",
                ValidationResult.PASS,
                alert_count=alert_count,
                alert_details=[{
                    "alert_time": datetime.now().isoformat(),
                    "host": "WIN-LAB-01",
                    "user": "TESTUSER",
                    "process": "mimikatz.exe",
                    "rule": rule_id
                }],
                reason=f"Alert fired {alert_count} time(s) in lookback window"
            )
        else:
            return ValidationResult(
                rule_id, technique_id, "splunk",
                ValidationResult.FAIL,
                reason="No alert generated — rule may need tuning or log source missing"
            )

    def _real_check(self, rule_id, technique_id, lookback_minutes) -> ValidationResult:
        """
        Real Splunk REST API check.
        Searches for events matching technique in the lookback window.
        """
        try:
            import requests
            import time
            import urllib3
            urllib3.disable_warnings()

            # Technique to SPL mapping
            TECHNIQUE_QUERIES = {
                "T1003.001": 'source="apt29_windows_events.csv" EventCode=4656 ObjectName=lsass.exe',
                "T1003.006": 'source="apt29_windows_events.csv" EventCode=4662 ObjectName="CN=Domain Controllers"',
                "T1562.001": 'source="apt29_windows_events.csv" EventCode=4104 CommandLine="*amsiInitFailed*"',
                "T1059.001": 'source="apt29_windows_events.csv" EventCode=4104 CommandLine="*EncodedCommand*"',
                "T1047":     'source="apt29_windows_events.csv" EventCode=4688 CommandLine="*wmic*"',
                "T1070.004": 'source="apt29_windows_events.csv" EventCode=4688 CommandLine="*vssadmin*"',
                "T1547.001": 'source="apt29_windows_events.csv" EventCode=4698',
                "T1110":     'source="apt29_windows_events.csv" EventCode=4625',
            }

            spl = TECHNIQUE_QUERIES.get(technique_id,
                'source="apt29_windows_events.csv" | head 5')

            headers = {
                "Authorization": f"Bearer {self.token}",
                "Content-Type": "application/x-www-form-urlencoded"
            }
            if self.port == 443:
                base_url = f"https://{self.host}/en-US/splunkd/__raw"
            else:
                base_url = f"https://{self.host}:{self.port}"

            # Step 1: Create search job
            resp = requests.post(
                f"{base_url}/services/search/jobs",
                data={
                    "search": f"search {spl}",
                    "earliest_time": f"-{lookback_minutes}m",
                    "latest_time": "now",
                    "output_mode": "json"
                },
                headers=headers,
                verify=False,
                timeout=30
            )

            if resp.status_code not in (200, 201):
                return ValidationResult(
                    rule_id, technique_id, "splunk",
                    ValidationResult.SKIP,
                    reason=f"Job creation failed: HTTP {resp.status_code}"
                )

            sid = resp.json().get("sid")

            # Step 2: Poll until done
            for _ in range(15):
                time.sleep(2)
                status_resp = requests.get(
                    f"{base_url}/services/search/jobs/{sid}",
                    params={"output_mode": "json"},
                    headers=headers,
                    verify=False,
                    timeout=15
                )
                state = status_resp.json().get("entry", [{}])[0]\
                        .get("content", {}).get("dispatchState", "")
                if state == "DONE":
                    break

            # Step 3: Get results
            results_resp = requests.get(
                f"{base_url}/services/search/jobs/{sid}/results",
                params={"output_mode": "json", "count": 100},
                headers=headers,
                verify=False,
                timeout=15
            )

            results = results_resp.json().get("results", [])
            count = len(results)
            status = ValidationResult.PASS if count > 0 else ValidationResult.FAIL

            return ValidationResult(
                rule_id, technique_id, "splunk", status,
                alert_count=count,
                alert_details=results[:3],
                reason=f"Splunk returned {count} real event(s) for {technique_id}"
            )

        except Exception as e:
            return ValidationResult(
                rule_id, technique_id, "splunk",
                ValidationResult.SKIP,
                reason=f"API connection failed: {e}"
            )


class SentinelValidator:
    """
    Validates rules against Microsoft Sentinel (Log Analytics) API.
    Falls back to mock mode if no credentials provided.
    """

    def __init__(self, workspace_id=None, api_key=None, mock=True):
        self.workspace_id = workspace_id
        self.api_key      = api_key
        self.mock         = mock or not (workspace_id and api_key)
        if self.mock:
            print("[SENTINEL] Running in MOCK mode — no real API call")

    def check_alert(self, rule_id: str, technique_id: str,
                    lookback_minutes: int = 15) -> ValidationResult:
        if self.mock:
            return self._mock_check(rule_id, technique_id)
        return self._real_check(rule_id, technique_id, lookback_minutes)

    def _mock_check(self, rule_id, technique_id) -> ValidationResult:
        fired = random.random() > 0.3
        if fired:
            alert_count = random.randint(1, 3)
            return ValidationResult(
                rule_id, technique_id, "sentinel",
                ValidationResult.PASS,
                alert_count=alert_count,
                alert_details=[{
                    "alert_time": datetime.now().isoformat(),
                    "computer": "SENTINEL-LAB",
                    "account": "LAB\\testuser",
                    "rule_id": rule_id
                }],
                reason=f"Sentinel alert fired {alert_count} time(s)"
            )
        else:
            return ValidationResult(
                rule_id, technique_id, "sentinel",
                ValidationResult.FAIL,
                reason="No Sentinel alert — check KQL logic or data connector"
            )

    def _real_check(self, rule_id, technique_id, lookback_minutes) -> ValidationResult:
        try:
            import requests
            ago = f"ago({lookback_minutes}m)"
            kql = f"""SecurityAlert
| where TimeGenerated > {ago}
| where AlertName contains "{rule_id}"
| count"""

            url = f"https://api.loganalytics.io/v1/workspaces/{self.workspace_id}/query"
            resp = requests.post(
                url,
                json={"query": kql},
                headers={"Authorization": f"Bearer {self.api_key}",
                         "Content-Type": "application/json"},
                timeout=30
            )

            if resp.status_code == 200:
                tables = resp.json().get("tables", [])
                count = tables[0]["rows"][0][0] if tables else 0
                status = ValidationResult.PASS if count > 0 else ValidationResult.FAIL
                return ValidationResult(
                    rule_id, technique_id, "sentinel", status,
                    alert_count=count,
                    reason=f"Sentinel KQL returned {count} alert(s)"
                )
            else:
                return ValidationResult(
                    rule_id, technique_id, "sentinel",
                    ValidationResult.SKIP,
                    reason=f"Sentinel API error: HTTP {resp.status_code}"
                )
        except Exception as e:
            return ValidationResult(
                rule_id, technique_id, "sentinel",
                ValidationResult.SKIP,
                reason=f"API connection failed: {e}"
            )


class ElasticValidator:
    """Elastic SIEM validator — mock + real modes."""

    def __init__(self, host=None, api_key=None, mock=True):
        self.host    = host
        self.api_key = api_key
        self.mock    = mock or not (host and api_key)
        if self.mock:
            print("[ELASTIC] Running in MOCK mode — no real API call")

    def check_alert(self, rule_id, technique_id, lookback_minutes=15) -> ValidationResult:
        if self.mock:
            return self._mock_check(rule_id, technique_id)
        return self._real_check(rule_id, technique_id, lookback_minutes)

    def _mock_check(self, rule_id, technique_id) -> ValidationResult:
        fired = random.random() > 0.3
        if fired:
            return ValidationResult(
                rule_id, technique_id, "elastic",
                ValidationResult.PASS,
                alert_count=random.randint(1, 4),
                reason="Elastic alert fired in detection engine"
            )
        return ValidationResult(
            rule_id, technique_id, "elastic",
            ValidationResult.FAIL,
            reason="No Elastic alert — check EQL syntax or index pattern"
        )

    def _real_check(self, rule_id, technique_id, lookback_minutes) -> ValidationResult:
        try:
            import requests
            query = {
                "query": {
                    "bool": {
                        "must": [
                            {"match": {"kibana.alert.rule.name": rule_id}},
                            {"range": {"@timestamp": {"gte": f"now-{lookback_minutes}m"}}}
                        ]
                    }
                }
            }
            resp = requests.post(
                f"{self.host}/.alerts-security.alerts-default/_search",
                json=query,
                headers={"Authorization": f"ApiKey {self.api_key}",
                         "Content-Type": "application/json"},
                timeout=30
            )
            if resp.status_code == 200:
                count = resp.json()["hits"]["total"]["value"]
                status = ValidationResult.PASS if count > 0 else ValidationResult.FAIL
                return ValidationResult(
                    rule_id, technique_id, "elastic", status,
                    alert_count=count,
                    reason=f"Elastic returned {count} alert(s)"
                )
            return ValidationResult(
                rule_id, technique_id, "elastic",
                ValidationResult.SKIP,
                reason=f"Elastic API error: HTTP {resp.status_code}"
            )
        except Exception as e:
            return ValidationResult(
                rule_id, technique_id, "elastic",
                ValidationResult.SKIP, reason=str(e)
            )


# ── Main Validator Orchestrator ───────────────────────────────────────────────

class ArcenumValidator:
    """
    Orchestrates validation across platforms.
    Links emulation results → rule metadata → SIEM API checks.
    """

    PLATFORM_MAP = {
        "splunk":   SplunkValidator,
        "sentinel": SentinelValidator,
        "elastic":  ElasticValidator,
    }

    def __init__(self, results_dir="validation_results"):
        self.results_dir = Path(results_dir)
        self.results_dir.mkdir(parents=True, exist_ok=True)

    def validate(
        self,
        platform: str,
        rules: list[dict],          # from rule_deployer manifest
        emulation_results: list[dict] = None,
        platform_config: dict = None,
        engagement_name: str = "validation",
        lookback_minutes: int = 15,
        mock: bool = True
    ) -> dict:
        """
        Main validation function.

        Args:
            platform         : "splunk" | "sentinel" | "elastic"
            rules            : List of rule dicts from deployer manifest
            emulation_results: Results from technique emulator
            platform_config  : API credentials dict
            engagement_name  : Label for this run
            lookback_minutes : How far back to check for alerts
            mock             : Use mock mode (no real SIEM needed)
        """

        config = platform_config or {}
        ValidatorClass = self.PLATFORM_MAP.get(platform)
        if not ValidatorClass:
            print(f"[AVE] Platform '{platform}' not supported for validation.")
            return {}

        # Init platform validator
        validator = ValidatorClass(mock=mock, **config)

        print(f"\n{'='*55}")
        print(f"  ARCENUM — Rule Fire Validator")
        print(f"  Platform   : {platform.upper()}")
        print(f"  Rules      : {len(rules)}")
        print(f"  Lookback   : {lookback_minutes} minutes")
        print(f"  Mode       : {'MOCK' if mock else 'LIVE'}")
        print(f"{'='*55}\n")

        results = []

        for rule in rules:
            rule_id      = rule.get("rule_id", "UNKNOWN")
            technique_id = rule.get("mitre", rule.get("technique_id", "UNKNOWN"))

            print(f"[VAL] Checking {rule_id} ({technique_id})...")
            time.sleep(0.3)   # Slight delay to simulate API call

            result = validator.check_alert(rule_id, technique_id, lookback_minutes)

            icon = {"PASS": "✓", "FAIL": "✗", "GAP": "△", "SKIP": "-"}.get(result.status, "?")
            print(f"  {icon} {result.status:<5} — {rule.get('name', rule_id)}")
            if result.reason:
                print(f"         {result.reason}")

            results.append(result)

        # Build report
        report = self._build_report(engagement_name, platform, results)
        self._save_report(report, engagement_name, platform)
        self._print_summary(report)

        return report

    def _build_report(self, engagement_name, platform, results) -> dict:
        passed  = [r for r in results if r.status == ValidationResult.PASS]
        failed  = [r for r in results if r.status == ValidationResult.FAIL]
        gaps    = [r for r in results if r.status == ValidationResult.GAP]
        skipped = [r for r in results if r.status == ValidationResult.SKIP]
        total   = len(results)

        coverage_pct = round((len(passed) / total) * 100, 1) if total > 0 else 0

        return {
            "engagement":    engagement_name,
            "platform":      platform,
            "timestamp":     datetime.now().isoformat(),
            "generated_by":  "Arcenum Validation Engine v1.0",
            "summary": {
                "total":        total,
                "passed":       len(passed),
                "failed":       len(failed),
                "gaps":         len(gaps),
                "skipped":      len(skipped),
                "coverage_pct": coverage_pct
            },
            "results": [r.to_dict() for r in results],
            "failed_rules":  [r.rule_id for r in failed],
            "gap_rules":     [r.rule_id for r in gaps],
        }

    def _save_report(self, report, engagement_name, platform):
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe_name = engagement_name.replace(" ", "_").lower()
        out = self.results_dir / f"{safe_name}_{platform}_validation_{timestamp}.json"
        with open(out, "w") as f:
            json.dump(report, f, indent=2)
        print(f"\n[AVE] Validation report saved: {out}")

    def _print_summary(self, report):
        s = report["summary"]
        cov = s["coverage_pct"]
        bar_len = 30
        filled = int(bar_len * cov / 100)
        bar = "█" * filled + "░" * (bar_len - filled)

        print(f"\n{'='*55}")
        print(f"  ARCENUM — Validation Summary")
        print(f"{'='*55}")
        print(f"  Coverage   : [{bar}] {cov}%")
        print(f"  PASS       : {s['passed']}  ✓")
        print(f"  FAIL       : {s['failed']}  ✗")
        print(f"  GAP        : {s['gaps']}  △")
        print(f"  SKIP       : {s['skipped']}  -")
        if report["failed_rules"]:
            print(f"\n  Failed rules: {', '.join(report['failed_rules'])}")
        print(f"{'='*55}\n")


# ── Demo ──────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    validator = ArcenumValidator(results_dir="validation_results")

    # Simulate rules from deployer manifest
    test_rules = [
        {"rule_id": "ARC-001", "name": "LSASS Memory Access",     "mitre": "T1003.001"},
        {"rule_id": "ARC-002", "name": "DCSync Attack",           "mitre": "T1003.006"},
        {"rule_id": "ARC-003", "name": "AMSI Bypass",             "mitre": "T1562.001"},
        {"rule_id": "ARC-004", "name": "PowerShell Execution",    "mitre": "T1059.001"},
        {"rule_id": "ARC-005", "name": "WMI Persistence",         "mitre": "T1047"},
        {"rule_id": "ARC-006", "name": "Process Discovery",       "mitre": "T1057"},
    ]

    # Validate on Splunk (mock mode)
    validator.validate(
        platform="splunk",
        rules=test_rules,
        engagement_name="Acme FinTech",
        lookback_minutes=15,
        mock=True
    )

    # Validate on Sentinel (mock mode)
    validator.validate(
        platform="sentinel",
        rules=test_rules,
        engagement_name="HealthCorp Inc",
        lookback_minutes=15,
        mock=True
    )
