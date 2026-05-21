<div align="center">

  <img src="https://img.shields.io/github/stars/ArcenumSystems/Detection-Rules?style=for-the-badge&color=yellow&logo=github&cacheSeconds=3600" />
  <img src="https://img.shields.io/github/forks/ArcenumSystems/Detection-Rules?style=for-the-badge&color=blue&logo=github" />
  <img src="https://img.shields.io/github/issues/ArcenumSystems/Detection-Rules?style=for-the-badge&color=red&logo=github" />
  <img src="https://img.shields.io/github/last-commit/ArcenumSystems/Detection-Rules?style=for-the-badge&color=green&logo=github" />

  <br><br>

  <img src="https://img.shields.io/badge/Splunk-SPL-000000?style=for-the-badge&logo=splunk&logoColor=white" />
  <img src="https://img.shields.io/badge/Sentinel-KQL-0078D4?style=for-the-badge&logo=microsoft&logoColor=white" />
  <img src="https://img.shields.io/badge/CrowdStrike-FQL-CC0000?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Chronicle-YARA--L-4285F4?style=for-the-badge&logo=google&logoColor=white" />
  <img src="https://img.shields.io/badge/Elastic-EQL-005571?style=for-the-badge&logo=elasticsearch&logoColor=white" />
  <img src="https://img.shields.io/badge/Sigma-Universal-005E9C?style=for-the-badge" />

  <br><br>

  <img src="https://img.shields.io/badge/MITRE_ATT%26CK-v14.0-e8382f?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Architecture-Advanced_%26_Correlation-22c55e?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Coverage-6_Platforms-a855f7?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Version-3.0.0-f59e0b?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Rules-60%2B-ff4444?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Threat_Actors-8-6366f1?style=for-the-badge" />
  <img src="https://img.shields.io/badge/AVE-Live_Validated-00d4aa?style=for-the-badge" />

  <br><br>

# Arcenum Systems — Universal SIEM Detection Rules

**If this project helped you, please ⭐ star the repo — it helps others find it!**

> *"We don't just write detection rules. We prove they work."*

</div>

> **Author:** Pradhyumna Ghogare
> **Copyright:** © 2026 Pradhyumna Ghogare / Arcenum Systems
> **Project:** Arcenum Systems Universal Threat Detection Engine
> **Version:** 3.0.0
> **MITRE ATT&CK:** v14.0

---

> ⚠️ **PROPRIETARY DETECTION LOGIC**
> All detection patterns, correlation logic, APT fingerprints, kill chain models, and MITRE mappings
> are original research by **Pradhyumna Ghogare / Arcenum Systems**.
> Sample rules provided for evaluation. Full library available under licensed engagement.
> Do not redistribute without written authorization.

---

## Overview

Production-grade, real-world APT-based detection rules for all major SIEM platforms.
Every rule is based on **documented threat actor behavior from actual incidents**.

Each rule includes:
- `WHY THIS FIRES` — so your SOC knows exactly who is in the environment
- `TROUBLESHOOTING` — step-by-step fix if the rule is not firing
- `MITRE ATT&CK` — technique, tactic, and threat actor mapping
- `CONTACT` — where to reach for IR support

**Every rule in this library is validated using the [Arcenum Validation Engine (AVE)](#arcenum-validation-engine-ave) — live-tested against real SIEM data before delivery.**

---

## The Problem We Solve

Most organizations have a SIEM. Most SIEMs have rules.

**But do those rules actually fire when an attacker moves?**

The answer is usually: *nobody knows.*

Arcenum solves this with automated adversary emulation + live SIEM validation — proving coverage before threats do.

---

## Repository Structure

```
arcenum-systems-detection-rules/
├── splunk/
│   ├── advanced/          # Single-event SPL detections
│   └── correlation/       # Multi-stage kill chain correlations
├── sentinel/
│   ├── advanced/          # KQL analytics rules
│   └── correlation/       # Multi-stage KQL correlations
├── crowdstrike/
│   ├── advanced/          # CrowdStrike FQL detections
│   └── correlation/       # FQL kill chain correlations
├── chronicle/
│   ├── advanced/          # YARA-L single detections
│   └── correlation/       # YARA-L multi-event correlations
├── elastic/
│   ├── advanced/          # EQL detection rules
│   └── correlation/       # EQL sequence correlations
├── sigma/
│   ├── advanced/          # Universal Sigma rules
│   └── correlation/       # Sigma correlation rules
├── AVE/                   # Arcenum Validation Engine
│   ├── ave.py             # Main CLI — runs full pipeline
│   ├── mapper/            # TTP Mapper + Rule Deployer
│   ├── emulator/          # ATT&CK Technique Emulator
│   ├── validator/         # Live SIEM Rule Validator
│   └── reporter/          # Executive PDF Report Generator
└── docs/
    └── methodology.md
```

---

## Threat Actor Coverage

| Actor | Origin | TTPs Covered | Platforms |
|---|---|---|---|
| **APT29 (Cozy Bear)** | Russia | SUNBURST, DLL sideload, Golden SAML, DCSync, AMSI bypass | All 6 |
| **APT41 (Winnti/Barium)** | China | WMI persistence, supply chain, DCOM, kill chain | All 6 |
| **Lazarus Group** | North Korea | Clipboard hijack, crypto theft, Docker miner, kill chain | All 6 |
| **BlackCat/ALPHV** | Unknown | Full ransomware kill chain | All 6 |
| **Scattered Spider** | English | MFA fatigue, SIM swap, cloud attacks | All 6 |
| **LockBit 3.0** | Unknown | Rapid encryption, pre-ransomware recon | All 6 |
| **Volt Typhoon** | China | LOTL recon, IMDS SSRF, critical infra | All 6 |
| **FIN7 (Carbanak)** | Eastern Europe | DCOM lateral movement, DNS tunneling | All 6 |

---

## Rule Categories

| Category | Advanced | Correlation |
|---|---|---|
| Credential Access | LSASS, DCSync, Kerberoasting, Golden Ticket, Golden SAML | APT29 kill chain |
| Defense Evasion | AMSI bypass, ETW patch, GuardDuty disable | — |
| Persistence | WMI subscriptions (APT41) | APT41 kill chain |
| Ransomware | Shadow copy deletion, rapid encryption | Full ransomware kill chain |
| Cloud | AWS GuardDuty, Golden SAML | — |
| Network | DNS tunneling, C2 beaconing | Brute force → C2 |
| Identity | MFA fatigue, SIM swap | — |
| Container | cgroup escape, Docker socket abuse | — |
| Lateral Movement | DCOM (FIN7) | Lazarus kill chain |
| Collection | Clipboard hijack (Lazarus) | — |

---

## Arcenum Validation Engine (AVE)

> The only detection validation pipeline that **proves your rules fire** — automatically.

```
Client Environment
       ↓
ATT&CK TTP Mapper      ← identifies relevant techniques for your environment
       ↓
Rule Deployer          ← auto-deploys matching rules to your SIEM
       ↓
Technique Emulator     ← safely simulates adversary behavior (no harm)
       ↓
Rule Fire Validator    ← live SIEM API check: PASS / FAIL / GAP
       ↓
Executive Gap Report   ← coverage %, risk rating, remediation plan (PDF)
```

### One Command. Full Pipeline.

```bash
python AVE/ave.py --client "Your Company" \
                  --platform splunk \
                  --actor APT29 \
                  --splunk-host your-instance.splunkcloud.com \
                  --splunk-port 443 \
                  --splunk-token YOUR_TOKEN
```

### Example Output

```
═══════════════════════════════════════════════════════
  AVE PIPELINE COMPLETE
═══════════════════════════════════════════════════════
  Client      : Acme FinTech
  Platform    : SPLUNK (LIVE)
  Rules       : 6 deployed
  Coverage    : 83.3%
  Pass/Fail   : 5 / 1
  Report      : reports/acme_fintech_splunk_report.pdf
═══════════════════════════════════════════════════════
```

**Live-validated against real Splunk Enterprise. Not simulated. Not mocked.**

---

## Services

> Full detection library and AVE pipeline available under licensed engagement.

| Tier | What You Get | Price |
|---|---|---|
| **Starter** | 10 custom rules + gap report + deployment guide | $299 |
| **Growth** | 25 rules + AVE validation + quarterly update | $699 |
| **Enterprise** | Full coverage + live validation + retainer | $1,499+ |

**Every engagement includes:**
- ✅ AVE-validated rules — proven to fire before delivery
- ✅ WHY THIS FIRES context for every rule
- ✅ Executive gap report (PDF)
- ✅ MITRE ATT&CK v14 mapping
- ✅ Troubleshooting guide per rule

---

## Deployment

### Splunk
```
Settings → Searches, Reports and Alerts → Import .spl file
```

### Microsoft Sentinel
```
Analytics → Create → Import rule → Upload .kql file
```

### CrowdStrike Falcon
```
Investigate → Event Search → Paste .fql query
```

### Google Chronicle
```
Detection Engine → Rules → New Rule → Import .yaral file
```

### Elastic SIEM
```
Security → Rules → Import rules → Upload .toml file
```

### Sigma (Universal)
```bash
pip install sigmatools
sigmac -t splunk sigma/advanced/lsass_access.yml
sigmac -t sentinel sigma/advanced/lsass_access.yml
```

---

## Troubleshooting

Every rule contains a `TROUBLESHOOTING` section. If a rule is not firing:
1. Follow the in-rule troubleshooting steps first
2. Open an issue at [github.com/ArcenumSystems/Detection-Rules](https://github.com/ArcenumSystems/Detection-Rules)
3. Contact: [github.com/PradhyumnaGhogare](https://github.com/PradhyumnaGhogare)

---

## About

**Pradhyumna Ghogare** — Detection & Response Engineer | Founder, Arcenum Systems

4+ years across 24×7 enterprise SOC environments. Hands-on with CrowdStrike Falcon, Microsoft Sentinel, Splunk, and AWS GuardDuty. Independent security researcher focused on detection engineering, adversary TTP simulation, and SOC tooling.

- 🔗 **GitHub:** [github.com/PradhyumnaGhogare](https://github.com/PradhyumnaGhogare)
- 🏢 **Arcenum Systems:** [github.com/ArcenumSystems](https://github.com/ArcenumSystems)
- 📧 **Engage:** pradhyumna.ghogare.career@gmail.com
- 💼 **Linkedin** https://www.linkedin.com/in/pradhyumna-ghogare-513002347

---

**Ready to know if your SIEM actually works?**
DM on GitHub or email — free coverage gap assessment available.

---

*Engineered for adversaries who think no one is watching.*
**— Pradhyumna Ghogare, Arcenum Systems © 2026**
