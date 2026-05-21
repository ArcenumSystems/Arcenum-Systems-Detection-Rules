# Arcenum Systems — Detection Engineering Methodology

## Philosophy

> "A detection rule that hasn't been validated is a hypothesis, not a detection."

At Arcenum Systems, every rule we deliver is:
1. Built from real-world APT incident data — not vendor documentation
2. Tested against actual attack telemetry
3. Validated via the Arcenum Validation Engine (AVE)
4. Documented with WHY THIS FIRES context for SOC analysts

---

## The AVE Pipeline

```
Stage 1: TTP Mapping
  → Client environment profiled
  → Relevant MITRE ATT&CK techniques identified
  → Threat actor profiles matched

Stage 2: Rule Deployment
  → Matching rules from Arcenum library selected
  → Auto-deployed to client SIEM platform
  → Platform-native format (SPL / KQL / EQL / FQL / YARA-L)

Stage 3: Adversary Emulation
  → ATT&CK techniques safely simulated
  → Real telemetry generated on client endpoints
  → No production impact — controlled execution

Stage 4: Live Validation
  → SIEM API queried post-emulation
  → PASS / FAIL / GAP status confirmed per rule
  → Coverage percentage calculated

Stage 5: Executive Reporting
  → PDF gap report generated
  → Risk rating assigned
  → Remediation roadmap delivered
```

---

## Rule Quality Standard

Every Arcenum rule must pass:

- [ ] Logic review — does it actually detect the TTP?
- [ ] False positive analysis — known benign processes excluded
- [ ] WHY THIS FIRES documentation written
- [ ] MITRE ATT&CK technique mapped
- [ ] Threat actor attribution documented
- [ ] Troubleshooting guide included
- [ ] AVE validation passed (live SIEM test)

---

## Contact

- Website: arcenum-systems.vercel.app
- GitHub: github.com/ArcenumSystems
- Email: pradhyumna.ghogare.career@gmail.com

© 2024 Pradhyumna Ghogare / Arcenum Systems
