"""
Arcenum Validation Engine (AVE)
Stage 3: Technique Emulator
Safely simulates ATT&CK techniques to test if detection rules fire.
Author: Pradhyumna Ghogare / Arcenum Systems

WARNING: Run only in isolated lab/test environments.
         Never run against production systems.
"""

import subprocess
import platform
import json
import time
import os
from pathlib import Path
from datetime import datetime
from typing import Optional


# ── Technique Registry ────────────────────────────────────────────────────────
# Each technique has:
#   - id          : MITRE technique ID
#   - name        : Human readable name
#   - tactic      : MITRE tactic
#   - simulate()  : Safe simulation function
#   - cleanup()   : Undo any changes made
#   - os_support  : Which OS this runs on

class TechniqueResult:
    def __init__(self, technique_id, name, status, output="", error="", duration=0.0):
        self.technique_id = technique_id
        self.name = name
        self.status = status        # "executed" | "skipped" | "error"
        self.output = output
        self.error = error
        self.duration = duration
        self.timestamp = datetime.now().isoformat()

    def to_dict(self):
        return {
            "technique_id": self.technique_id,
            "name": self.name,
            "status": self.status,
            "output": self.output,
            "error": self.error,
            "duration_seconds": round(self.duration, 2),
            "timestamp": self.timestamp
        }


class ArcenumEmulator:
    """
    Safe technique emulator — generates telemetry that detection rules
    should catch, without causing actual harm.
    """

    def __init__(self, results_dir: str = "emulation_results"):
        self.results_dir = Path(results_dir)
        self.results_dir.mkdir(parents=True, exist_ok=True)
        self.os = platform.system().lower()  # windows / linux / darwin
        self.results = []

        # Register all supported techniques
        self.techniques = {
            "T1003.001": self._emulate_lsass_access,
            "T1003.006": self._emulate_dcsync,
            "T1562.001": self._emulate_amsi_bypass,
            "T1059.001": self._emulate_powershell_execution,
            "T1547.001": self._emulate_registry_run_key,
            "T1057":     self._emulate_process_discovery,
            "T1082":     self._emulate_system_info_discovery,
            "T1083":     self._emulate_file_directory_discovery,
            "T1105":     self._emulate_ingress_tool_transfer,
            "T1070.004": self._emulate_file_deletion,
        }

    # ── Public API ──────────────────────────────────────────────────────────

    def run(self, technique_ids: list[str], engagement_name: str = "test") -> list[dict]:
        """
        Run emulation for a list of technique IDs.

        Args:
            technique_ids   : e.g. ["T1003.001", "T1059.001"]
            engagement_name : Label for this emulation run

        Returns:
            List of TechniqueResult dicts
        """
        print(f"\n{'='*55}")
        print(f"  ARCENUM — Technique Emulator")
        print(f"  Engagement : {engagement_name}")
        print(f"  OS         : {self.os.upper()}")
        print(f"  Techniques : {len(technique_ids)}")
        print(f"{'='*55}\n")

        self.results = []

        for tid in technique_ids:
            if tid in self.techniques:
                print(f"[EMU] Running {tid}...")
                start = time.time()
                try:
                    result = self.techniques[tid]()
                    result.duration = time.time() - start
                    status_icon = "✓" if result.status == "executed" else "⚠"
                    print(f"  {status_icon} {tid} — {result.status.upper()} ({result.duration:.2f}s)")
                except Exception as e:
                    result = TechniqueResult(
                        tid, tid, "error",
                        error=str(e),
                        duration=time.time() - start
                    )
                    print(f"  ✗ {tid} — ERROR: {e}")
                self.results.append(result)
            else:
                print(f"  - {tid} — NOT SUPPORTED (skipping)")
                self.results.append(TechniqueResult(
                    tid, tid, "skipped",
                    output="Technique not in emulator registry"
                ))

        # Save results
        self._save_results(engagement_name)
        self._print_summary()

        return [r.to_dict() for r in self.results]

    # ── Technique Simulations ───────────────────────────────────────────────
    # Each function generates REAL telemetry (logs/events) safely
    # without causing actual damage.

    def _emulate_lsass_access(self) -> TechniqueResult:
        """
        T1003.001 - LSASS Memory Access
        Generates a process open event targeting lsass.exe via tasklist.
        On Windows: uses PowerShell Get-Process to query lsass PID.
        On Linux:   simulates with /proc scanning (safe).
        """
        if self.os == "windows":
            cmd = ["powershell", "-Command",
                   "Get-Process lsass | Select-Object Id, Name, CPU"]
            output = self._run_cmd(cmd)
            return TechniqueResult(
                "T1003.001", "LSASS Memory Access",
                "executed", output=output
            )
        else:
            # Linux safe simulation — just list processes named 'bash'
            cmd = ["ps", "aux"]
            output = self._run_cmd(cmd)
            return TechniqueResult(
                "T1003.001", "LSASS Memory Access",
                "executed",
                output=f"[LINUX SIMULATION] Process list captured\n{output[:200]}"
            )

    def _emulate_dcsync(self) -> TechniqueResult:
        """
        T1003.006 - DCSync
        Simulates by generating LDAP-style query telemetry.
        Safe: just logs the attempt, no actual replication.
        """
        # Write a simulated DCSync log entry
        log_entry = {
            "event": "simulated_dcsync_attempt",
            "technique": "T1003.006",
            "description": "Simulated DS-Replication-Get-Changes request",
            "target_dc": "DC01.lab.local",
            "requesting_user": "TESTUSER",
            "timestamp": datetime.now().isoformat(),
            "note": "AVE SIMULATION — not a real DCSync"
        }
        log_path = self.results_dir / "dcsync_simulation.json"
        with open(log_path, "w") as f:
            json.dump(log_entry, f, indent=2)

        return TechniqueResult(
            "T1003.006", "DCSync Attack Simulation",
            "executed",
            output=f"Simulation log written to {log_path}"
        )

    def _emulate_amsi_bypass(self) -> TechniqueResult:
        """
        T1562.001 - AMSI Bypass
        Simulates by writing known AMSI bypass string patterns to a temp file.
        Safe: file is not executed, just created for EDR/SIEM telemetry.
        """
        # Write known bypass pattern to temp file (not executed)
        bypass_pattern = "# AVE SIMULATION\n# amsiInitFailed = $true\n# This is NOT executed — telemetry test only"
        temp_path = self.results_dir / "amsi_bypass_test.ps1"
        with open(temp_path, "w") as f:
            f.write(bypass_pattern)

        return TechniqueResult(
            "T1562.001", "AMSI Bypass Simulation",
            "executed",
            output=f"Bypass pattern written (not executed): {temp_path}"
        )

    def _emulate_powershell_execution(self) -> TechniqueResult:
        """
        T1059.001 - PowerShell Execution
        Runs a harmless PowerShell command to generate process telemetry.
        """
        if self.os == "windows":
            cmd = ["powershell", "-EncodedCommand",
                   "V3JpdGUtT3V0cHV0ICJBQ0UgU2ltdWxhdGlvbiI="]  # "Write-Output 'ACE Simulation'"
            output = self._run_cmd(cmd)
        else:
            cmd = ["echo", "AVE PowerShell simulation on Linux"]
            output = self._run_cmd(cmd)

        return TechniqueResult(
            "T1059.001", "PowerShell Execution",
            "executed", output=output
        )

    def _emulate_registry_run_key(self) -> TechniqueResult:
        """
        T1547.001 - Registry Run Key Persistence
        On Windows: reads HKCU Run key (no write).
        On Linux: simulates with a log entry.
        """
        if self.os == "windows":
            cmd = ["reg", "query",
                   r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"]
            output = self._run_cmd(cmd)
        else:
            output = "[LINUX] Registry simulation — wrote persistence log"
            log = {"event": "registry_run_key_sim", "technique": "T1547.001",
                   "key": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                   "note": "AVE SIMULATION"}
            with open(self.results_dir / "registry_sim.json", "w") as f:
                json.dump(log, f, indent=2)

        return TechniqueResult(
            "T1547.001", "Registry Run Key",
            "executed", output=output
        )

    def _emulate_process_discovery(self) -> TechniqueResult:
        """T1057 - Process Discovery"""
        cmd = ["ps", "aux"] if self.os != "windows" else ["tasklist"]
        output = self._run_cmd(cmd)
        return TechniqueResult(
            "T1057", "Process Discovery",
            "executed", output=output[:300]
        )

    def _emulate_system_info_discovery(self) -> TechniqueResult:
        """T1082 - System Information Discovery"""
        cmd = ["uname", "-a"] if self.os != "windows" else ["systeminfo"]
        output = self._run_cmd(cmd)
        return TechniqueResult(
            "T1082", "System Info Discovery",
            "executed", output=output[:300]
        )

    def _emulate_file_directory_discovery(self) -> TechniqueResult:
        """T1083 - File and Directory Discovery"""
        cmd = ["ls", "-la", "/tmp"] if self.os != "windows" else ["dir", "C:\\"]
        output = self._run_cmd(cmd)
        return TechniqueResult(
            "T1083", "File Directory Discovery",
            "executed", output=output[:300]
        )

    def _emulate_ingress_tool_transfer(self) -> TechniqueResult:
        """
        T1105 - Ingress Tool Transfer
        Simulates by writing a fake download log — no actual download.
        """
        log = {
            "event": "simulated_tool_download",
            "technique": "T1105",
            "url": "http://SIMULATION.lab.local/payload.exe",
            "destination": "/tmp/ave_sim_payload",
            "note": "AVE SIMULATION — no actual download occurred"
        }
        with open(self.results_dir / "ingress_sim.json", "w") as f:
            json.dump(log, f, indent=2)

        return TechniqueResult(
            "T1105", "Ingress Tool Transfer Simulation",
            "executed", output="Simulated download log written"
        )

    def _emulate_file_deletion(self) -> TechniqueResult:
        """T1070.004 - File Deletion (indicator removal)"""
        # Create and immediately delete a temp file
        temp = self.results_dir / "ave_cleanup_test.tmp"
        temp.write_text("AVE file deletion simulation")
        temp.unlink()
        return TechniqueResult(
            "T1070.004", "File Deletion",
            "executed", output="Temp file created and deleted — telemetry generated"
        )

    # ── Helpers ─────────────────────────────────────────────────────────────

    def _run_cmd(self, cmd: list[str], timeout: int = 10) -> str:
        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=timeout
            )
            return result.stdout or result.stderr
        except subprocess.TimeoutExpired:
            return "[TIMEOUT]"
        except FileNotFoundError:
            return f"[CMD NOT FOUND: {cmd[0]}]"

    def _save_results(self, engagement_name: str):
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe_name = engagement_name.replace(" ", "_").lower()
        out_file = self.results_dir / f"{safe_name}_emulation_{timestamp}.json"
        data = {
            "engagement": engagement_name,
            "timestamp": timestamp,
            "os": self.os,
            "results": [r.to_dict() for r in self.results]
        }
        with open(out_file, "w") as f:
            json.dump(data, f, indent=2)
        print(f"\n[AVE] Results saved: {out_file}")

    def _print_summary(self):
        executed = sum(1 for r in self.results if r.status == "executed")
        skipped  = sum(1 for r in self.results if r.status == "skipped")
        errors   = sum(1 for r in self.results if r.status == "error")
        total    = len(self.results)

        print(f"\n{'='*55}")
        print(f"  ARCENUM — Emulation Summary")
        print(f"{'='*55}")
        print(f"  Total      : {total}")
        print(f"  Executed   : {executed}  ✓")
        print(f"  Skipped    : {skipped}  -")
        print(f"  Errors     : {errors}  ✗")
        print(f"{'='*55}\n")


# ── Demo ──────────────────────────────────────────────
if __name__ == "__main__":
    emulator = ArcenumEmulator(results_dir="emulation_results")

    # Simulate APT29 TTPs
    apt29_ttps = [
        "T1003.001",   # LSASS
        "T1003.006",   # DCSync
        "T1562.001",   # AMSI Bypass
        "T1059.001",   # PowerShell
        "T1057",       # Process Discovery
        "T1082",       # System Info
    ]

    results = emulator.run(
        technique_ids=apt29_ttps,
        engagement_name="APT29 Simulation — Lab"
    )
