"""
Arcenum Validation Engine (AVE)
Stage 2: Rule Deployer
Finds matching rules for client environment and exports them ready-to-deploy.
Author: Pradhyumna Ghogare / Arcenum Systems
"""

import os
import shutil
import json
from pathlib import Path
from datetime import datetime
from typing import Optional
import sys

sys.path.append(str(Path(__file__).parent.parent))
from mapper.ttp_mapper import ArcenumTTPMapper


SUPPORTED_PLATFORMS = ["splunk", "sentinel", "elastic", "crowdstrike", "chronicle", "sigma"]


class ArcenumRuleDeployer:
    """
    Takes client environment info → finds matching rules → exports deploy package.
    """

    def __init__(self, repo_root: str = "."):
        self.repo_root = Path(repo_root)
        self.mapper = ArcenumTTPMapper(
            metadata_dir=str(self.repo_root / "metadata")
        )

    def deploy_for_client(
        self,
        client_name: str,
        platform: str,
        ttps: Optional[list[str]] = None,
        actors: Optional[list[str]] = None,
        tactics: Optional[list[str]] = None,
        output_dir: str = "deployments"
    ) -> dict:
        """
        Main deploy function.

        Args:
            client_name : Client or engagement name
            platform    : Target SIEM platform
            ttps        : List of MITRE technique IDs e.g. ["T1003.001", "T1059.001"]
            actors      : List of threat actors e.g. ["APT29", "Lazarus Group"]
            tactics     : List of MITRE tactics e.g. ["Credential Access"]
            output_dir  : Where to save deployment package

        Returns:
            Deployment manifest dict
        """

        if platform not in SUPPORTED_PLATFORMS:
            raise ValueError(f"Platform '{platform}' not supported. Choose from: {SUPPORTED_PLATFORMS}")

        print(f"\n[AVE] Starting deployment for client: {client_name}")
        print(f"[AVE] Target platform: {platform.upper()}")

        # Collect all matching rules
        matched_rules = []

        if ttps:
            for ttp in ttps:
                rules = self.mapper.find_by_ttp(ttp, platform=platform)
                matched_rules.extend(rules)
                print(f"[AVE] TTP {ttp} → {len(rules)} rule(s) found")

        if actors:
            for actor in actors:
                rules = self.mapper.find_by_actor(actor, platform=platform)
                # Avoid duplicates
                existing_ids = {r["rule_id"] for r in matched_rules}
                new_rules = [r for r in rules if r["rule_id"] not in existing_ids]
                matched_rules.extend(new_rules)
                print(f"[AVE] Actor '{actor}' → {len(new_rules)} new rule(s) found")

        if tactics:
            for tactic in tactics:
                rules = self.mapper.find_by_tactic(tactic, platform=platform)
                existing_ids = {r["rule_id"] for r in matched_rules}
                new_rules = [r for r in rules if r["rule_id"] not in existing_ids]
                matched_rules.extend(new_rules)
                print(f"[AVE] Tactic '{tactic}' → {len(new_rules)} new rule(s) found")

        if not matched_rules:
            print("[AVE] No matching rules found for given parameters.")
            return {}

        # Create deployment folder
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe_name = client_name.replace(" ", "_").lower()
        deploy_path = self.repo_root / output_dir / f"{safe_name}_{platform}_{timestamp}"
        deploy_path.mkdir(parents=True, exist_ok=True)

        # Copy rule files
        deployed_files = []
        missing_files = []

        for rule in matched_rules:
            rule_rel_path = rule["platforms"].get(platform)
            if not rule_rel_path:
                continue

            src = self.repo_root / rule_rel_path
            dst = deploy_path / Path(rule_rel_path).name

            if src.exists():
                shutil.copy2(src, dst)
                deployed_files.append({
                    "rule_id": rule["rule_id"],
                    "name": rule["name"],
                    "file": Path(rule_rel_path).name,
                    "mitre": rule["mitre"]["technique"],
                    "severity": rule["severity"]
                })
            else:
                missing_files.append(rule["rule_id"])

        # Generate manifest
        manifest = {
            "engagement": {
                "client": client_name,
                "platform": platform,
                "timestamp": timestamp,
                "generated_by": "Arcenum Validation Engine v1.0"
            },
            "query": {
                "ttps": ttps or [],
                "actors": actors or [],
                "tactics": tactics or []
            },
            "results": {
                "total_matched": len(matched_rules),
                "deployed": len(deployed_files),
                "missing": len(missing_files)
            },
            "rules": deployed_files,
            "missing_rule_ids": missing_files,
            "deploy_path": str(deploy_path)
        }

        # Save manifest as JSON
        manifest_path = deploy_path / "manifest.json"
        with open(manifest_path, "w") as f:
            json.dump(manifest, f, indent=2)

        # Print summary
        self._print_deploy_summary(manifest)

        return manifest

    def _print_deploy_summary(self, manifest: dict):
        r = manifest["results"]
        print(f"\n{'='*55}")
        print(f"  ARCENUM — Deployment Package Ready")
        print(f"{'='*55}")
        print(f"  Client    : {manifest['engagement']['client']}")
        print(f"  Platform  : {manifest['engagement']['platform'].upper()}")
        print(f"  Matched   : {r['total_matched']} rules")
        print(f"  Deployed  : {r['deployed']} files")
        if r["missing"] > 0:
            print(f"  Missing   : {r['missing']} rule files (add to repo)")
        print(f"\n  Rules included:")
        for rule in manifest["rules"]:
            sev = rule["severity"].upper()
            print(f"    [{sev}] {rule['rule_id']} — {rule['name']}")
            print(f"           MITRE: {rule['mitre']} | File: {rule['file']}")
        print(f"\n  Output: {manifest['deploy_path']}")
        print(f"{'='*55}\n")


# ── Demo ──────────────────────────────────────────────
if __name__ == "__main__":
    deployer = ArcenumRuleDeployer(repo_root=".")

    # Scenario 1: Client suspects APT29 — deploy all APT29 rules for Splunk
    deployer.deploy_for_client(
        client_name="Acme FinTech",
        platform="splunk",
        actors=["APT29"]
    )

    # Scenario 2: Client wants specific TTP coverage on Sentinel
    deployer.deploy_for_client(
        client_name="HealthCorp Inc",
        platform="sentinel",
        ttps=["T1003.001", "T1003.006"],
        tactics=["Defense Evasion"]
    )
