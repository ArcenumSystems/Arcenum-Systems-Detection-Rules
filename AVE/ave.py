"""
Arcenum Validation Engine (AVE)
Main CLI Entry Point
Author: Pradhyumna Ghogare / Arcenum Systems
"""

import argparse
import sys
import json
from pathlib import Path
from datetime import datetime

sys.path.append(str(Path(__file__).parent))

from mapper.ttp_mapper import ArcenumTTPMapper
from mapper.rule_deployer import ArcenumRuleDeployer
from emulator.technique_emulator import ArcenumEmulator
from validator.rule_validator import ArcenumValidator
from reporter.report_generator import ArcenumReportGenerator

BANNER = """
╔══════════════════════════════════════════════════════╗
║         ARCENUM VALIDATION ENGINE  v1.0              ║
║         Detection Engineering · Arcenum Systems      ║
╚══════════════════════════════════════════════════════╝
"""

SUPPORTED_PLATFORMS = ["splunk", "sentinel", "elastic", "crowdstrike", "chronicle"]


def parse_args():
    parser = argparse.ArgumentParser(description="Arcenum Validation Engine")
    parser.add_argument("--client",   required=True)
    parser.add_argument("--platform", required=True, choices=SUPPORTED_PLATFORMS)
    parser.add_argument("--actor",    nargs="+")
    parser.add_argument("--ttp",      nargs="+")
    parser.add_argument("--tactic",   nargs="+")
    parser.add_argument("--no-emulate",  action="store_true")
    parser.add_argument("--no-validate", action="store_true")
    parser.add_argument("--no-report",   action="store_true")
    parser.add_argument("--lookback", type=int, default=15)
    parser.add_argument("--splunk-host",  default=None)
    parser.add_argument("--splunk-port",  type=int, default=8089)
    parser.add_argument("--splunk-token", default=None)
    return parser.parse_args()


def print_step(n, title):
    print(f"\n{'─'*55}")
    print(f"  STAGE {n} — {title}")
    print(f"{'─'*55}")


def main():
    print(BANNER)
    args = parse_args()

    if not any([args.actor, args.ttp, args.tactic]):
        print("[ERROR] Provide at least one of: --actor, --ttp, --tactic")
        sys.exit(1)

    start_time = datetime.now()
    print(f"  Client   : {args.client}")
    print(f"  Platform : {args.platform.upper()}")
    if args.actor:  print(f"  Actors   : {', '.join(args.actor)}")
    if args.ttp:    print(f"  TTPs     : {', '.join(args.ttp)}")
    if args.tactic: print(f"  Tactics  : {', '.join(args.tactic)}")

    # STAGE 1
    print_step(1, "TTP Mapper")
    mapper = ArcenumTTPMapper(metadata_dir="metadata")
    mapper.print_summary()

    # STAGE 2
    print_step(2, "Rule Deployer")
    deployer = ArcenumRuleDeployer(repo_root=".")
    manifest = deployer.deploy_for_client(
        client_name=args.client,
        platform=args.platform,
        ttps=args.ttp,
        actors=args.actor,
        tactics=args.tactic,
        output_dir="deployments"
    )

    if not manifest or not manifest.get("rules"):
        print("\n[AVE] No matching rules found.")
        sys.exit(0)

    deployed_rules = manifest["rules"]

    # STAGE 3
    emulation_results = []
    if not args.no_emulate:
        print_step(3, "Technique Emulator")
        technique_ids = list({r["mitre"] for r in deployed_rules})
        emulator = ArcenumEmulator(results_dir="emulation_results")
        emulation_results = emulator.run(
            technique_ids=technique_ids,
            engagement_name=args.client
        )
    else:
        print_step(3, "Technique Emulator — SKIPPED")

    # STAGE 4
    validation_report = {}
    if not args.no_validate:
        print_step(4, "Rule Fire Validator")

        platform_config = {}
        use_mock = True

        if args.splunk_host and args.splunk_token:
            platform_config = {
                "host":  args.splunk_host,
                "port":  args.splunk_port,
                "token": args.splunk_token
            }
            use_mock = False
            print(f"  [LIVE] Connecting to {args.splunk_host}:{args.splunk_port}")
        else:
            print("  [MOCK] No credentials provided — using simulation")

        validator = ArcenumValidator(results_dir="validation_results")
        validation_report = validator.validate(
            platform=args.platform,
            rules=deployed_rules,
            emulation_results=emulation_results,
            platform_config=platform_config,
            engagement_name=args.client,
            lookback_minutes=args.lookback,
            mock=use_mock
        )
    else:
        print_step(4, "Rule Fire Validator — SKIPPED")

    # STAGE 5
    report_path = None
    if not args.no_report and validation_report:
        print_step(5, "Executive Gap Report")
        gen = ArcenumReportGenerator(output_dir="reports")
        report_path = gen.generate(validation_report)
    else:
        print_step(5, "Executive Report — SKIPPED")

    # Summary
    elapsed = (datetime.now() - start_time).seconds
    print(f"\n{'═'*55}")
    print(f"  AVE PIPELINE COMPLETE")
    print(f"{'═'*55}")
    print(f"  Client      : {args.client}")
    print(f"  Platform    : {args.platform.upper()}")
    print(f"  Rules       : {len(deployed_rules)} deployed")
    if validation_report:
        s = validation_report.get("summary", {})
        print(f"  Coverage    : {s.get('coverage_pct', 0)}%")
        print(f"  Pass/Fail   : {s.get('passed',0)} / {s.get('failed',0)}")
    if report_path:
        print(f"  Report      : {report_path}")
    print(f"  Time        : {elapsed}s")
    print(f"{'═'*55}\n")


if __name__ == "__main__":
    main()
