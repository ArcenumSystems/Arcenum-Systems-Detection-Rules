"""
Arcenum Validation Engine (AVE)
Stage 1: Rule Metadata System + TTP Mapper
Author: Pradhyumna Ghogare / Arcenum Systems
"""

import os
import yaml
from pathlib import Path
from typing import Optional


class ArcenumTTPMapper:
    """
    Maps MITRE ATT&CK TTPs to Arcenum detection rules.
    Scans metadata files and returns matching rules for a given platform.
    """

    def __init__(self, metadata_dir: str = "metadata"):
        self.metadata_dir = Path(metadata_dir)
        self.index = self._build_index()

    def _build_index(self) -> list[dict]:
        """Load all metadata YAML files into memory."""
        rules = []
        for file in self.metadata_dir.glob("*.yml"):
            with open(file, "r") as f:
                data = yaml.safe_load(f)
                if data:
                    rules.append(data)
        print(f"[AVE] Loaded {len(rules)} rules from metadata index.")
        return rules

    def find_by_ttp(self, technique_id: str, platform: Optional[str] = None) -> list[dict]:
        """
        Find rules matching a MITRE technique ID.
        Optionally filter by platform.

        Args:
            technique_id: e.g. "T1003.001"
            platform: e.g. "splunk", "sentinel", "elastic"

        Returns:
            List of matching rule metadata dicts
        """
        matched = []
        for rule in self.index:
            if rule.get("mitre", {}).get("technique") == technique_id:
                if platform:
                    if platform in rule.get("platforms", {}):
                        matched.append(rule)
                else:
                    matched.append(rule)
        return matched

    def find_by_actor(self, actor_name: str, platform: Optional[str] = None) -> list[dict]:
        """
        Find all rules covering a specific threat actor.

        Args:
            actor_name: e.g. "APT29", "Lazarus Group"
            platform: optional platform filter
        """
        matched = []
        for rule in self.index:
            actors = rule.get("threat_actors", [])
            if actor_name in actors:
                if platform:
                    if platform in rule.get("platforms", {}):
                        matched.append(rule)
                else:
                    matched.append(rule)
        return matched

    def find_by_tactic(self, tactic: str, platform: Optional[str] = None) -> list[dict]:
        """
        Find all rules under a MITRE tactic.

        Args:
            tactic: e.g. "Credential Access", "Defense Evasion"
        """
        matched = []
        for rule in self.index:
            if rule.get("mitre", {}).get("tactic", "").lower() == tactic.lower():
                if platform:
                    if platform in rule.get("platforms", {}):
                        matched.append(rule)
                else:
                    matched.append(rule)
        return matched

    def get_rule_path(self, rule_id: str, platform: str) -> Optional[str]:
        """
        Get file path for a specific rule on a specific platform.

        Args:
            rule_id: e.g. "ARC-001"
            platform: e.g. "splunk"
        """
        for rule in self.index:
            if rule.get("rule_id") == rule_id:
                return rule.get("platforms", {}).get(platform)
        return None

    def coverage_summary(self) -> dict:
        """
        Generate a coverage summary across all TTPs and platforms.
        """
        summary = {
            "total_rules": len(self.index),
            "tactics": {},
            "platforms": {},
            "actors": {},
            "severity": {"critical": 0, "high": 0, "medium": 0, "low": 0}
        }

        for rule in self.index:
            # Tactic coverage
            tactic = rule.get("mitre", {}).get("tactic", "Unknown")
            summary["tactics"][tactic] = summary["tactics"].get(tactic, 0) + 1

            # Platform coverage
            for platform in rule.get("platforms", {}).keys():
                summary["platforms"][platform] = summary["platforms"].get(platform, 0) + 1

            # Actor coverage
            for actor in rule.get("threat_actors", []):
                summary["actors"][actor] = summary["actors"].get(actor, 0) + 1

            # Severity
            sev = rule.get("severity", "medium")
            if sev in summary["severity"]:
                summary["severity"][sev] += 1

        return summary

    def print_summary(self):
        """Pretty print coverage summary."""
        s = self.coverage_summary()
        print("\n" + "="*50)
        print("  ARCENUM VALIDATION ENGINE — Coverage Summary")
        print("="*50)
        print(f"  Total Rules : {s['total_rules']}")
        print(f"\n  By Tactic:")
        for t, count in s["tactics"].items():
            print(f"    {t:<30} {count} rules")
        print(f"\n  By Platform:")
        for p, count in s["platforms"].items():
            print(f"    {p:<15} {count} rules")
        print(f"\n  By Threat Actor:")
        for a, count in s["actors"].items():
            print(f"    {a:<25} {count} rules")
        print(f"\n  By Severity:")
        for sev, count in s["severity"].items():
            print(f"    {sev:<10} {count} rules")
        print("="*50 + "\n")


# ── Demo ──────────────────────────────────────────────
if __name__ == "__main__":
    mapper = ArcenumTTPMapper(metadata_dir="metadata")

    # Print full coverage summary
    mapper.print_summary()

    # Find rules for a specific TTP
    print("[QUERY] Rules for T1003.001 on Splunk:")
    rules = mapper.find_by_ttp("T1003.001", platform="splunk")
    for r in rules:
        print(f"  {r['rule_id']} — {r['name']} [{r['severity'].upper()}]")
        print(f"  Path: {r['platforms']['splunk']}")

    # Find rules for APT29
    print("\n[QUERY] Rules covering APT29:")
    rules = mapper.find_by_actor("APT29")
    for r in rules:
        print(f"  {r['rule_id']} — {r['name']} | TTP: {r['mitre']['technique']}")

    # Find rules by tactic
    print("\n[QUERY] All Credential Access rules:")
    rules = mapper.find_by_tactic("Credential Access")
    for r in rules:
        print(f"  {r['rule_id']} — {r['name']}")
