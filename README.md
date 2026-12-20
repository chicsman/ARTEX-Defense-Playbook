# ARTEX Machine-Speed Response Playbook — Microsoft Stack

A defensive playbook for responding to AI-accelerated intrusion at machine speed, built for the Microsoft security stack: Microsoft Sentinel, Defender XDR, Defender for Endpoint / Identity / Cloud Apps / Office 365, Entra ID, Intune, and Azure.

## The problem

AI hacking tooling has compressed intrusion timelines. The playbook is grounded in observed tradecraft reported in FBI FLASH-20261113-001 and Microsoft's Storm-3358 reporting: anonymous upload and SSRF entry, curl/netcat-based RATs (WISP, vshell, AdaptixC2), Azure Kudu/SCM abuse, password spray, API enumeration, Kerberoasting and DCSync, and exfiltration to attacker-controlled endpoints — with privileged access reached in under three hours in reported cases.

Human-speed triage loses that race. The design goal is therefore **reversible, automated containment in minutes**, with humans approving the irreversible steps.

## What's in the playbook (summary)

The full playbook is 1,160 lines of implementation detail. A public redacted edition is in this repo as [`PLAYBOOK-REDACTED.md`](PLAYBOOK-REDACTED.md) — structure, threat model, kill-chain mapping, phase design, and detection/SOAR design intact, with detection queries, watchlist contents, thresholds, and tenant-specific configuration withheld.

- **Threat model and kill chain:** a 10-stage kill chain mapped stage-by-stage to MITRE ATT&CK and to the specific control that breaks each stage.
- **Phases 0–9:** preparation and rollback-first change discipline; exposure reduction (Kudu/SCM lockdown, anonymous-upload and SSRF controls, API auth/IDOR, secrets in front ends); identity speed-breakers (phishing-resistant MFA, Entra ID Protection auto-remediation, PIM with no standing privilege, app-consent and federation lockdown, workload-identity hygiene); endpoint/runtime hardening (Defender ASR audit-to-block, AIR levels, application control); Defender XDR Automatic Attack Disruption configured deliberately, with an exclusion register as the guardrail that makes automation safe to enable; network/egress segmentation (server egress default-deny as the anti-exfiltration control, DNS filtering, tunnel detection); Azure cloud hardening; and deception (canary credentials, canary files, honeypots).
- **Detections A1–A14:** fourteen detections with placement rationale across Defender XDR custom detections, Sentinel NRT rules, and scheduled analytics — including honest notes on platform limits (e.g. NRT rule caps, Attack Disruption auto-isolate being preview and workstations-only).
- **SOAR playbooks PB-A1–PB-A8:** tiered automation — Tier 0 reversible auto-containment, a time-boxed approval gate that escalates on timeout, and an identity-kill procedure with double password reset.
- **Validation and metrics:** lab-only validation scenarios, target MTTD under 5 minutes and auto-containment under 15 minutes, plus blind spots and rollback procedures stated plainly.

## Design principles

- Automate the reversible; gate the irreversible behind a human with a timeout that escalates rather than silently expiring.
- Every automated action ships with its exclusion register and undo procedure, rehearsed before it is enabled.
- State platform limits at the point of use. A control that is preview, partial, or workstation-only is labelled as such, never oversold.

## Status

Complete playbook, written for implementation by the defending team. The redacted public edition is published here; the full document, detection logic, and configuration detail are held back deliberately — they describe a live defensive posture.

## My part

Commissioned and owned by Richard Orie from my role defending an organisation on the Microsoft security stack. The playbook was drafted with AI assistance under my direction, grounded in the public FBI and Microsoft reporting cited above; implementation in my environment is mine.
