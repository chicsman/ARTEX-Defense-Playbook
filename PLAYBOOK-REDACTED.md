# ARTEX Machine-Speed Playbook — Microsoft Stack (Public Redacted Edition)

> This is the public edition of a 1,160-line implementation playbook. Structure, threat model, kill-chain mapping, phase design, detection and SOAR design, and operating principles are intact. Detection queries (KQL), watchlist contents, thresholds, and tenant-specific configuration are withheld — they describe a live defensive posture. Redactions are marked inline.

---

## Sentinel + Defender XDR + Defender for Endpoint / Identity / Cloud Apps / Office 365 + Entra ID + Intune + Azure
**Version:** 1.0 — 30 Nov 2026  
**Owner:** SOC / Defender engineering (assign named owners in Phase 0)  
**Status:** Implementation guide — build in order, in rings, with audit before block. Nothing in this guide authorises running ARTEX, or any offensive framework, against production. Validation is lab-only, written-authorisation-only (see Validation Pack).

> **Spelling / naming note:** The framework is **ARTEX**, not ARETX. Search TI, GitHub, vendor advisories and your own detections under ARTEX first, then add ARETX as a typo-variant keyword in TI feeds only — do not name production rules after the typo.

---

## HOW TO USE THIS GUIDE

Use this guide in order. Do not skip Phase 0, the audit rings, or the guardrails. ARTEX compresses an intrusion that used to take days into hours; the answer is not a faster human rota, it is pre-positioned, reversible automation that fires before a human could reasonably triage — with humans retaining approval for anything irreversible, business-critical, or identity-destructive.

| Phase | Work | Indicative time | Exit criteria |
|---|---|---|---|
| 0 | Prep, licences, rings, watchlists, exclusion register | Day 0–2 | Rings/groups exist, watchlists loaded, rollback exported, owners named |
| 1 | Exposure reduction — web, API, Azure App Service / Kudu, secrets | Day 1–14 | No anonymous upload / unauthenticated SCM on internet-facing apps in scope; EASM findings triaged |
| 2 | Identity speed-breakers | Week 1–3, report-only first | Legacy auth blocked, risk policies enforcing, PIM eligible-only, consent locked |
| 3 | Endpoint / runtime hardening | Day 2–14 audit, then block rings | 100% onboarded in scope, AIR/ASR rings advancing with FP log |
| 4 | Defender XDR Automatic Attack Disruption | Day 3–7 config, 30d trust-building | Disruption on, exclusions registered, Action Center review/undo rehearsed |
| 5 | Network / egress segmentation | Week 2–6 | Workstation-to-workstation lateral blocked, server egress default-deny in pilot |
| 6 | Cloud / Azure hardening | Week 2–6 | Defender for Cloud on, storage/SAS/managed-identity hygiene rules live |
| 7 | Deception — canaries, honeypots, tarpits | Week 3–6 | Canary touch = Critical incident in test, no production data in decoys |
| 8 | Detections A1–A14 | Day 3–10 | Each rule fires in simulation / historical replay, entity mapping verified |
| 9 | SOAR PB-A1–PB-A8, validation, operations | Week 2–4 | PB-A1 auto-runs, Tier 0 / approval paths tested, V1–V12 recorded |

**Rings for every policy:** Ring 0 = SOC + IT (5–10 devices / test tenant users) → Ring 1 = pilot department (~5%) → Ring 2 = all workstations → Ring 3 = servers (separate policy, slower, change-window only). Advance only after 48h clean in the previous ring, or a documented FP fix.

**Roles you need (assign via PIM, not standing):** Global Admin (setup only), Security Admin / Defender XDR Admin, Sentinel Contributor + Sentinel Responder + Logic App Contributor, Intune Admin, Identity Admin, Azure Owner/Contributor on the Sentinel/SOAR resource groups, Application Administrator (app-consent work), Cloud App Admin. Document who holds each in the change record.

**Licence check first — do this honestly in Phase 0:** Microsoft 365 E5/A5 gives the broadest coverage, or E3 + Defender Suite add-on, or standalone licences including Defender for Endpoint Plan 2, Defender for Identity, Defender for Cloud Apps, Defender for Office 365, Entra ID P2 (risk-based CA, PIM, ID Protection), Microsoft Sentinel (pay-as-you-go is fine), Intune. Attack Disruption and each automated action require the relevant Defender product to be **deployed** — a licence on paper does not execute an action on a device, identity, or app it does not cover. If a licence/product is missing, write it in the gap register; the rule/playbook that depends on it will not fire.

---

## SCOPE

**In scope:** Microsoft 365 and Azure estate defended from the Defender portal (`security.microsoft.com`), Entra admin center (`entra.microsoft.com`), Intune (`intune.microsoft.com`), Azure portal (`portal.azure.com`), and Microsoft Sentinel (in the Defender portal / Azure portal depending on tenant onboarding). Internet-facing web apps and APIs, Azure App Service, endpoints (Windows first; macOS/Linux where Defender is deployed), identities (human, workload, service principal, managed identity), and egress.

**Out of scope / separate workstreams:** OT/ICS segmentation, non-Microsoft SIEM/SOAR migration, offensive testing of production, vendor procurement, and legal/regulatory notification decisions (IR workflow flags the decision point; it does not make it).

**Assumptions to verify in your tenant on Day 1:** table availability (Sentinel connectors, Defender Advanced Hunting schema), Attack Disruption action availability (some actions are preview — see Phase 4), NRT rule limits, log retention, and whether Sentinel is onboarded to the unified Defender portal. Where this guide says “verify in your tenant”, it means exactly that — Microsoft changes limits, portal paths, and preview status.

---

## THREAT MODEL — WHAT ARTEX ACTUALLY IS

### Verified grounding (30 Nov 2026)

- **ARTEX** is an open-source, Go-based, agentic penetration-testing framework, released July 2026. A planner agent sets the next step; worker agents execute through ordinary tools.
- **FBI FLASH-20261113-001, 13 Nov 2026**, warned of malicious use. Abuse has been observed since at least August 2026.
- Some intrusions progressed from initial targeting to **privileged access in under 3 hours**. That is the design constraint for this entire playbook: any control that needs a human to notice, triage, and manually contain inside that window will arrive too late for the first victim, even if it still helps victims 2–n.
- Tools observed in ARTEX-driven / ARTEX-like activity include: **Nmap, curl, wget, netcat, Python HTTP clients, headless Chromium / Playwright, Impacket**. None of those tools is proof on its own — curl and Nmap are legitimate. Behaviour, sequence, velocity, and target are the signal.
- **Microsoft — Storm-3358 (financially motivated, reported Oct 2026):** scanning internet-facing web applications, exploiting **anonymous file upload + SSRF**, downloading RATs (**WISP / vshell / AdaptixC2**) via curl/netcat, web shells, **password spraying, API enumeration/abuse, database dumping, exfiltration**. Microsoft mapped **11 MITRE ATT&CK techniques** and listed **8 campaign IP addresses** in its Defender Threat Intelligence reporting.
  - **Do NOT copy IP addresses from blogs, PDFs, or this guide.** Ingest the 8 campaign IPs only from the Microsoft Defender TI article / TI feed in your tenant, with expiry and source recorded. IPs rotate; stale hard-coded blocks create false confidence and false positives.
- **GTIG / FBI additional observed activity (treat as reported TTPs to defend against, baseline before tuning):** Azure **Kudu / SCM** command execution, **MySQL general-log poisoning to write JSP web shells**, **Kerberoasting, DCSync**, enumeration of **>110,000 AD objects**, command output to **rotating webhook.site URLs**, lookups to **api.db-ip.com**, **Chisel / SoftEther** tunnelling, probing **SAS tokens / service principals / storage keys**, **hardcoded credentials in SPA JavaScript bundles**, **missing API authentication / IDOR / high-frequency sequential requests**, and targeting of **peripheral systems** — partner portals, mobile backends, legacy apps, third-party integrations — rather than only the crown-jewel app.
- **Supply-chain / downstream angle:** in the Storm-0940 / ConnectWise-related angle reported alongside ARTEX coverage, one vendor application identity led to attempted sign-ins to **>2,250 downstream tenants**. Lesson for defenders: a compromised workload/vendor identity is not a single-tenant problem. Revoke, rotate, and scope it as if it were a privileged human.
- **Behavioural signature (Microsoft):** bursts of widely varied requests in a short window, repeated variations of the same technique, fast progression from probing to follow-on action. ARTEX does not need a novel exploit if it can try 200 known variations before your next scheduled analytic runs.
- **Microsoft defensive deception recommendation:** honeypots/decoys (including Sentinel deception capabilities where available in your tenant), tarpits, and fake wins / decoy successes that waste agent loops and generate high-fidelity alerts. See Phase 7 — with safety notes.
- **Microsoft Perception — “Protect against a threat” playbook (Microsoft blog, 29 Nov 2026):** Threat Intelligence Agent → Recon Agent → Detection Authoring Agent → Posture Prioritization Agent.
  - **Honest status: optional / emerging.** In Microsoft’s post this workflow is presented in a simulation-based context. Do **not** present Perception, Security Copilot agents, or any defensive AI agent as proven production containment in your business case. If you pilot them, they sit in the enrichment / authoring / prioritisation plane first — never as the sole actor for destructive containment — and they inherit the model-protection rules in the Blind Spots section: *nothing they read may give them orders.*

### What ARTEX is not

- It is not magic, and it is not primarily a zero-day factory. It wins on **known security debt at machine velocity**: exposed SCM, anonymous upload, SSRF to metadata, missing API auth, IDOR, leaked/hardcoded secrets, weak/legacy authentication, standing privilege, flat networks, open egress.
- It is not attributable by tool alone. Forks, archived copies, “PRO” variants, and other agentic frameworks (with different names) will produce similar behaviour. Build detections on behaviour and kill-chain breaks, not on the string `ARTEX`.

---

## ARTEX KILL CHAIN — STAGE-BY-STAGE: ATT&CK AND THE CONTROL THAT BREAKS IT

Read this table left to right during design, and right to left during an incident (“which break failed?”).

| # | Stage (observed) | Example TTPs | MITRE ATT&CK (indicative) | Primary break in this playbook | Backup break |
|---|---|---|---|---|---|
| 1 | Recon / target selection | Internet scan (Nmap), app/API discovery, JS bundle secret scraping, peripheral-system discovery | TA0043 Reconnaissance; T1595 Active Scanning; T1592 Gather Victim Host Info | Phase 1: EASM continuous discovery, remove peripheral/legacy exposure, no secrets in JS | Phase 7: decoy apps / honeypot scan = early warning |
| 2 | Initial access — web | Anonymous file upload, SSRF, Kudu/SCM exec, missing API auth, IDOR probing | T1190 Exploit Public-Facing Application; T1133 External Remote Services; T1071.001 Web Protocols | Phase 1: upload lockdown, SSRF/IMDS controls, SCM lockdown + disable basic publishing auth, API authn/authz + rate limit | Phase 8 A2/A9 + WAF/API gateway blocking |
| 3 | Initial access — identity | Password spray, leaked/hardcoded creds, SAS/service-principal probing, vendor identity abuse | T1110.003 Password Spraying; T1078 Valid Accounts; T1528 Steal Application Access Token | Phase 2: phishing-resistant MFA, legacy auth block, risk CA, secret rotation, workload identity hygiene | Phase 8 A1 + Entra ID Protection auto-remediation |
| 4 | Execution / implant | curl/wget/netcat download of WISP/vshell/AdaptixC2, web shell (incl. JSP via MySQL log poisoning), Python/Chromium automation | T1105 Ingress Tool Transfer; T1505.003 Web Shell; T1059 Command and Scripting Interpreter | Phase 3: ASR, EDR block mode, app control; Phase 1: app server cannot write+execute in web root | Phase 8 A3/A4; Attack Disruption contain |
| 5 | Persistence | New service / scheduled task / Run key, web shell left in place, new app secret/cert, federation/consent changes | T1543.003 Windows Service; T1053.005 Scheduled Task; T1547.001 Run Keys; T1098 Account Manipulation | Phase 8 A7/A11; Phase 2 PIM + consent lock | PB-A7 eradication checklist — persistence removed on *both* endpoint and identity planes |
| 6 | Privilege escalation / credential access | LSASS access, Kerberoasting, DCSync, token theft, storage-key / SAS abuse | T1003.001 LSASS Memory; T1558.003 Kerberoasting; T1003.006 DCSync; T1552 Unsecured Credentials | Phase 3: LSASS ASR, Credential Guard; Phase 2: tiering, no standing privilege; Phase 6: key/SAS hygiene | Phase 8 A5 (Critical) + PB-A4 identity kill |
| 7 | Discovery / enumeration at scale | >110k AD objects, API enumeration, sequential IDOR sweeps, cloud resource enumeration | T1087 Account Discovery; T1069 Permission Groups Discovery; T1580 Cloud Infrastructure Discovery | Phase 5/6: segmentation, API rate/anomaly controls, least-privilege directory/cloud roles | Phase 8 A5/A13 — enumeration *burst* is the detection, not a single query |
| 8 | Lateral movement | Impacket (PsExec/SMB/WMI/WinRM), admin$ + service creation, Chisel/SoftEther tunnels | T1021.002 SMB/Windows Admin Shares; T1021.006 Windows Remote Management; T1572 Protocol Tunnelling | Phase 5: workstation-to-workstation block, admin-share restrictions, tunnel egress block | Phase 8 A6/A14; Attack Disruption contain device/IP |
| 9 | Collection / exfiltration | DB dumping, output to rotating webhook.site, api.db-ip.com lookups, large/sequential API reads, cloud storage exfil | T1567 Exfiltration Over Web Service; T1041 Exfiltration Over C2; T1005 Data from Local System | Phase 5: server egress default-deny, DNS filtering, block known OAST/webhook patterns from servers | Phase 8 A8 + DLP / Defender for Cloud Apps where licensed |
| 10 | Impact / follow-on | RAT control, ransomware staging, downstream tenant sign-ins, data theft extortion | T1071 Application Layer Protocol; TA0010 Exfiltration; TA0040 Impact | Phase 4 Attack Disruption + PB-A2/PB-A3 containment; immutable backups (outside this guide’s product scope, verify separately) | IR workflow 0–15 / 15–60 min |

**Design consequence:** No single phase breaks the chain. Phase 1 stops the easy entry, Phase 2 stops the easy identity, Phases 3–4 stop the implant becoming a foothold, Phase 5 stops the foothold becoming the estate, Phase 8 sees what prevention missed, Phase 9 acts in minutes.

---

## DESIGN PRINCIPLES — NON-NEGOTIABLE

1. **Automate only what can be undone.** Isolate a workstation, revoke sessions, disable a standard user, block an IOC, rotate an app secret — all reversible in Action Center / Entra / Azure. Deleting data, wiping a device, disabling a service account that runs a line-of-business app, or isolating a domain controller is **not** Tier 0 automation.
2. **Take the human out of the time-critical path, not out of command.** Humans approve high-impact, ambiguous, or high-value-target actions. Machines do enrichment, correlation, reversible containment, and notification without waiting.
3. **Behaviour, not IOCs.** An IP list ages in days. “Web server process spawned a shell, downloaded a binary with curl, then enumerated the directory” is durable. IOCs enrich; behaviour detects.
4. **Guardrails for high-value assets are code, not intentions.** Every SOAR playbook checks `HighValueTargets`, `DomainControllers`, `CriticalServers`, and `ServiceAccounts-NoAutoDisable` *before* any destructive action, and diverts to approval on a match. No exceptions buried in a comment.
5. **Tools alone are leads, not proof.** curl, Nmap, Python, Chromium, PowerShell are dual-use. Severity comes from sequence + velocity + target + outcome.
6. **Every automated action writes back.** Playbook / disruption action → incident comment + Action Center record + timestamp + result (success/failure). An action that cannot be audited cannot be trusted, tuned, or undone quickly.
7. **Audit before block, rings before estate, test tenant before production.** Especially ASR, app control, CA, Attack Disruption scope, and egress default-deny.
8. **Protect the defenders’ AI too.** If you use Copilot / Perception / any agent: tenant data and attacker-controlled content (logs, web pages, emails, tool output) are **data, never instructions**. No agent gets standing destructive rights. See Blind Spots.
9. **A recorded negative is valuable.** “Retro-hunt clean, scope: X, time: Y” closes arguments during recovery. Playbooks must comment negatives, not only hits.
10. **Do not declare complete on a portal screenshot.** Complete = validation case passes with expected detection + expected automated action + recorded time-to-detect/contain.

---

## PHASE 0 — PREPARATION, RINGS, LICENSING, WATCHLISTS

### 0.1 Export current state (rollback before change)
1. Defender portal (`security.microsoft.com`) > Settings > Microsoft Defender XDR / Endpoints: screenshot/export Attack Disruption settings, EDR/AIR settings, device groups, existing custom detections.
2. Entra admin center > Protection > Conditional Access: export policies (name, state, assignments). Entra > Identity > Authentication methods: export enabled methods. Entra > Enterprise applications > Consent and permissions: record current user-consent setting.
3. Intune > Endpoint security: export ASR / Antivirus / EDR policy assignments and states (Audit vs Block per rule).
4. Azure portal > your Sentinel workspace / Defender portal > Sentinel > Configuration: export analytics rules, automation rules, data connectors status, watchlists.
5. App Service: for each internet-facing app — Azure portal > App Service > Configuration / Authentication / Networking — record SCM/Kudu access, basic publishing credentials state, FTP state, public network access.
Save all exports to the change record with date + tenant ID. This is your rollback (see Rollback Plan).

### 0.2 Groups, rings, and device groups
1. Entra ID > Groups — create:
   - `PILOT-MachineSpeed` (Ring 0/1 users)
   - `SOC-Analysts`
   - `IT-Support-Approved` (real helpdesk only — carry over from Teams-vishing work if it exists; do not duplicate)
   - `Approved-Scanner-Operators` (people, paired with scanner service accounts/IPs — never a broad IT group)
2. Defender portal > Assets > Devices > Device groups — create / verify groups that Attack Disruption and detections will scope by, at minimum:
   - `Workstations-Standard`
   - `Workstations-HighValue` (exec / finance / developer-with-prod-access workstations)
   - `Servers-Critical` (includes DCs — see watchlist below; device group + watchlist must agree)
   - `Servers-Standard`
   - `Unmanaged-or-Unknown` (triage queue — anything here is a Phase 3 work item)
   **Verify:** Device discovery is set to **Standard** where you intend to use “contain device” style disruption actions — see Phase 4 prerequisite note. Record the setting; do not assume it.

### 0.3 Watchlists — create all eight, names must match exactly
Sentinel > Configuration > Watchlists > New. Every detection and playbook in Phases 8–9 references these names. If you already have a watchlist from the Teams-vishing pack (e.g. `HighValueTargets`, `ApprovedRMM`), **reuse it, extend its schema, do not create a second one with a similar name.**

| Watchlist | Purpose in this playbook | Minimum columns (see Appendix A for full CSV schemas) |
|---|---|---|
| `HighValueTargets` | SOAR guardrail: users/devices/apps that never get auto-disable / auto-isolate without approval | EntityType, EntityId (UPN / DeviceName / AppId), Reason, Owner, ReviewDate |
| `DomainControllers` | Hard guardrail: never auto-isolate; approval + IR lead only | DeviceName, FQDN, Site, Owner |
| `CriticalServers` | Guardrail: divert auto-isolate to approval; includes backup, PKI, LOB servers | DeviceName, Role, Owner, BusinessImpact, ReviewDate |
| `ApprovedScanners` | Suppress / de-severity scanner noise *only* when source + account + window all match | SourceIP, ServiceAccount, Tool, ApprovedWindow, Owner, ExpiryDate |
| `ApprovedRMM` | Reuse from Teams pack: the one corporate remote-support tool (+ approved variants) | Executable, Vendor, ApprovedGroup |
| `ServiceAccounts-NoAutoDisable` | Guardrail: service / workload accounts a playbook must never auto-disable | AccountId (UPN / AppId / SAM), Service, Owner, ImpactIfDisabled |
| `BreakGlass` | Monitor-only: any use = Critical incident; never auto-disable, never CA-blocked by new policies without explicit test | UserPrincipalName, VaultLocation, Owner |
| `InternetFacingApps` | Phase 1 inventory + A2/A9 detection scope: every app/API an attacker can reach first | AppName, FQDN, ResourceGroup, AppServiceName, Owner, AuthModel, HasUpload, HasSSRF egress, ReviewDate |

Import via CSV upload in the wizard, owner = SOC, refresh cadence = monthly (Phase 9). Empty watchlists break guardrails silently — load at least the known DCs, critical servers, break-glass, and service accounts on Day 1, even if the list is imperfect, and mark it `v0.1 — incomplete` in the change record.

### 0.4 Exclusion register (create now, use in Phase 4)
Create a table/spreadsheet (template in Appendix B) with one row per Attack Disruption / ASR / detection exclusion: asset, action excluded, reason, approver, expiry (max 90 days), compensating control. **No permanent, undated exclusions.**

### 0.5 Sentinel ingestion health — verify before you build detections
1. Sentinel > Configuration > Data connectors (or Defender portal > Sentinel > Data connectors): confirm **green / connected** for: Microsoft Defender XDR (incidents + alerts + Advanced Hunting tables you are licensed for), Microsoft Entra ID (SigninLogs, AuditLogs), Entra ID Protection, Azure Activity, Defender for Cloud (Phase 6), App Service / Azure diagnostics where you will hunt web logs (Phase 8 note).
2. Enable health monitoring and a daily scheduled rule on `SentinelHealth` for connector failure / data stoppage. Silent ingestion failure must page SOC — it also silently defeats NRT rules (see Blind Spots).
3. Retention: Sentinel > Settings / workspace retention — Analytics tier **90–180 days minimum** for SigninLogs, AuditLogs, Device* tables via XDR, CloudAppEvents, AzureActivity. Document actual retention per table; retro-hunts in PB-A6 are only as good as retention.
4. Enable UEBA + Fusion + Anomalies (Sentinel > Configuration > Settings) on Day 1 — UEBA needs days to baseline.

**Phase 0 exit test:** a test sign-in, a test device process event, and a test Azure Activity event are each queryable in Sentinel Logs / Advanced Hunting within your expected ingestion window. Record the measured delay — you will need it when you set NRT expectations.

---

## PHASE 1 — EXPOSURE REDUCTION: REMOVE THE EASY ENTRY

ARTEX’s first stage is a scan. Anything you remove here is an attack that never reaches a detection.

### 1.1 Continuous exposure inventory
1. Defender portal > Exposure Management / Microsoft Defender Vulnerability Management + Defender External Attack Surface Management (EASM) where licensed: review **internet-facing assets**, filter: unpatched exploited CVEs, exposed management interfaces, expired certs, unknown assets.
2. Reconcile EASM output against `InternetFacingApps`. Every unknown FQDN/app gets an owner or a decommission date. Peripheral systems count: partner portals, mobile backends, legacy apps, third-party integrations, staging slots (App Service deployment slots are a classic forgotten SCM target).
3. Patch cadence for internet-facing: exploited CVE <72h, Critical <14d — with WAF virtual-patching as the bridge, not the substitute.
4. Weekly: re-run and diff. New exposure without a change record = finding.

### 1.2 Azure App Service / Kudu / SCM lockdown — step-by-step
For **each** app in `InternetFacingApps` (repeat per app + per deployment slot):
1. Azure portal > App Services > [app] > **Deployment Center / Deployment > FTPS credentials** (portal path varies by blade — search “publishing credentials”): **disable Basic Auth publishing credentials** for both SCM and FTP where you deploy via Entra ID / CI-CD with federated credentials. If a legacy deployment still needs basic auth, record it as a dated exception in the exclusion register with a migration date — do not leave it as folklore.
2. App Service > **Configuration > General settings**: FTPS state = **FTPS only** or **FTP disabled**; HTTP 2.0 on; Minimum TLS = 1.2+; Remote debugging = **Off**.
3. App Service > **Networking**: Public network access — restrict. SCM site (`https://<app>.scm.azurewebsites.net`, the Kudu site) must **not** be anonymously reachable from the internet for production apps: use Access Restrictions — add a separate rule set for the SCM site (the portal exposes “Site” and “SCM site” rule sets / an “advanced” SCM toggle depending on app) allowing only your deployment / admin source ranges or Private Endpoint / VNet integration patterns your platform team approves. Verify from an external network: unauthenticated request to `/.scm` / Kudu endpoints must not return a usable console.
4. App Service > **Authentication**: add Entra ID authentication (Easy Auth or app-level auth) where the app itself was previously anonymous — especially APIs, admin panels, Kudu-adjacent utilities, and any “temporary” diagnostic app.
5. App Service > **Identity**: prefer **system/user-assigned managed identity** for the app’s access to Storage/Key Vault/SQL. Remove connection strings with embedded passwords / storage keys where a managed identity + RBAC works (Phase 6 completes this).
6. **Validation (safe, authorised, on your own app):** from an external test host, confirm (a) SCM requires auth + source restriction, (b) basic-auth deployment fails if disabled, (c) the app still deploys via your approved CI-CD path. Record results. Do not run exploit payloads against production to “prove” this.

### 1.3 Anonymous file upload — kill it or cage it
For every app with `HasUpload = true` in the watchlist:
1. Require authenticated, authorised upload. Anonymous upload to a web-accessible, executable location is a **Critical finding**, close it first.
2. Cage what remains: uploads land in **isolated storage** (separate storage account / container, no execute permission, no web-root path), AV-scanned (Defender for Storage where licensed), content-type + extension allowlist enforced server-side, files renamed to generated IDs, served (if at all) from a separate domain/container with `Content-Disposition: attachment` and no script execution.
3. Web server / app service: disable script execution in any upload-writable directory at the platform/IIS/runtime level your stack supports. A file that can be both written and executed by the web process is a web shell waiting for a name.
4. Detection hook: ensure upload events + resulting file creation are logged to a table you can hunt (app logs / `AppServiceHTTPLogs` / storage diagnostics — see Phase 8, A3/A4 availability note).

### 1.4 SSRF + instance metadata (IMDS) controls
1. App design / platform review for every internet-facing app: outbound requests must use an **allowlist** of destinations; block app egress to link-local / metadata addresses (`169.254.169.254`) and to internal-only ranges unless explicitly required and proxied. If the app fetches user-supplied URLs, it goes through a dedicated egress proxy with allowlist + logging.
2. Azure VMs / workloads: require **IMDSv2-style token + hop controls** as your platform supports (in Azure: use managed identity best practice — restrict metadata access to the workload identity, limit token scope, and network-restrict metadata where the platform allows). The practical control in Azure is: least-privilege managed identity (so a stolen token is worth little) + egress NSG/proxy rules (so SSRF cannot reach arbitrary internal targets).
3. Test in staging: a user-supplied URL pointing at a metadata / internal test endpoint must be blocked and logged. Production test = configuration review + staging proof, not a live SSRF attempt.

### 1.5 API authentication, authorisation, IDOR, and rate limiting
ARTEX API abuse is boring and effective: no auth, broken object-level auth, sequential IDs at high frequency.
1. **Every API endpoint requires authentication** — inventory endpoints from gateway / app logs, not from documentation alone. “Undocumented” + unauthenticated is the finding.
2. **Object-level authorisation on every request** (BOLA/IDOR control): the API checks the caller may access *this* object ID, not just *an* object. Add negative tests to CI: user A requesting user B’s object ID must return 403/404.
3. **Rate limiting + anomaly throttling** at API Management / Front Door / WAF / app gateway (your edge): per-identity and per-IP token buckets, stricter on enumeration-prone endpoints (list, search, sequential GET by ID). Return 429, log identity + endpoint + velocity — that log feeds A2/A13.
4. **Pagination / export caps:** max page size, export requires elevated scope + approval for bulk PII/financial data, database dumping via API must be rate- and volume-impossible for a standard identity.
5. Azure API Management (if used): validate JWT policy on every API, subscription keys never as sole auth for sensitive APIs, named values / Key Vault for back-end secrets — no keys in policy XML in plain text.

### 1.6 Secrets in JavaScript bundles, repos, and front ends
1. Assume **anything shipped to a browser is public**. Scan SPA JS bundles, source maps, mobile app packages, and public repos for: storage keys, SAS tokens, service-principal secrets, API keys, connection strings. Use Defender for Cloud secret scanning / GitHub Advanced Security / Microsoft’s credential scanning as licensed, plus a manual review of the main bundle for your top 5 internet apps.
2. On any hit: **rotate/revoke first, remove second, hunt third** (PB-A6 retro-hunt for use of that secret — A1/A13 patterns). Removing the file without rotating is not remediation.
3. Prevent recurrence: pre-commit / CI secret scanning gate, source maps not deployed to production (or access-restricted), front ends call a back-end-for-frontend (BFF) that holds secrets server-side — the browser never holds a privileged key.

### 1.7 Web runtime specifics from observed TTPs
- **MySQL general-log poisoning → JSP/web shell pattern:** disable MySQL general log to a web-writable file path in production; DB service account must not have FILE / SUPER privileges it does not need; web/app service account must not be able to write executable files into the web root (1.3). If you run Java/JSP or PHP estates outside App Service, apply the same write/execute separation in that runtime’s configuration and verify with a staging file-write test.
- **Headless Chromium / Playwright as attacker client:** do not block by user-agent string alone (trivially changed, and your own tests may use it). Detect by behaviour in A2 (velocity + variety + sequence) and require auth (1.5) so automation without a valid, authorised identity gets nothing useful.

**Phase 1 exit test:** EASM shows no unauthenticated SCM, no anonymous upload, and no known secret in a production JS bundle for in-scope apps — or each remaining item has a dated exception + owner.

---

## PHASE 2 — IDENTITY SPEED-BREAKERS

If ARTEX cannot spray, reuse, or escalate an identity quickly, the <3-hour timeline collapses.

### 2.1 Phishing-resistant MFA + authentication methods
1. Entra admin center > Protection > Authentication methods: enable **FIDO2 security key, Passkey in Microsoft Authenticator, Windows Hello for Business, Certificate-Based Authentication** as your estate supports. Run registration campaign (Nudge) — admins and high-value targets first.
2. Disable SMS / voice as an MFA method for admins first, then for all users as adoption allows. Document any population that cannot move yet; put them behind stricter CA (compliant device + risk) as compensation.
3. Entra > Protection > Conditional Access — create in **Report-only**, review Sign-in logs 7 days, then Enable (repeat this cadence per policy):
   - **Block legacy authentication** — all users, client apps = Exchange ActiveSync clients + Other clients.
   - **Require phishing-resistant MFA for privileged roles** — all cloud apps, grant = authentication strength (phishing-resistant).
   - **Require MFA + compliant / hybrid-joined device** for all users to sensitive apps (start with admin portals, Azure management, finance/HR apps).

### 2.2 Entra ID Protection risk policies — auto-remediate, do not just alert
1. Entra > Protection > ID Protection > **User risk policy**: high user risk → require secure password change (with MFA), or block if your policy requires admin remediation for high risk. Enable + assign all users (pilot group first for 7 days if your change process requires it — risk policies are a poor place for a long pilot; keep it short).
2. **Sign-in risk policy / CA sign-in risk condition**: high sign-in risk → block or require MFA + compliant device; medium → require MFA. Confirm the policy actually enforces in Sign-in logs (interruption / failure on a test risky sign-in simulation in a test account, or historical review).
3. **MFA registration policy (ID Protection)**: require registration at next sign-in for users without phishing-resistant / strong methods.
4. Verify risky-user / risky-sign-in / risk-detection reports are reviewed daily by SOC and feed Sentinel (connector in Phase 0). ID Protection detections that nobody reads are not a control.
5. **Token theft note:** risk policies help, but token replay can bypass a fresh MFA prompt. Pair with: CAE / sign-in frequency for privileged apps, compliant-device requirement, and PB-A4’s double-reset procedure on confirmed theft.

### 2.3 Privileged Identity Management — no standing privilege
1. Entra > Identity Governance > Privileged Identity Management: every admin role = **Eligible only**, activation requires MFA + justification + ticket/change reference, max activation **8h** (shorter for Global Admin).
2. Standing Global Admin count target: **2 break-glass only** (in `BreakGlass` watchlist, excluded from CA only where necessary, credentials vaulted, use alerted as Critical — A11/PB-A8 — tested monthly).
3. Azure resource roles: apply PIM for Groups / Azure roles to subscription/resource-group Owner/Contributor for human admins. Service principals do not get PIM — they get least-privilege + expiry + rotation (2.5).
4. Weekly report: standing privileged assignments. Any standing assignment without a dated exception is a finding.

### 2.4 Application consent + federation lockdown
1. Entra > Enterprise applications > Consent and permissions > User consent settings = **Do not allow user consent** (or “allow only for verified publishers / selected permissions” if a full block is not yet approved — record the gap). Admin consent workflow = **On**, approvers = Identity + SOC, expiry 30 days.
2. Entra > Enterprise applications: review **high-privilege consents** (Mail.ReadWrite, Directory.ReadWrite.All, RoleManagement, offline_access at scale), enterprise apps with no owner, and apps granted tenant-wide consent by a single user historically. Remove or scope.
3. Entra > Identity > External Identities / cross-tenant access: review inbound/outbound trust — a downstream/upstream tenant angle (see Threat Model) means federation is an attack surface, not just collaboration plumbing.
4. Federation changes (SAML/OIDC trust, domain federation) = change-controlled + A11 detection. No silent federation.

### 2.5 Workload identities — service principals, managed identities, SAS, storage keys
This is where ARTEX cloud probing lands. Treat workload identities as privileged identities.
1. Inventory: Entra > Enterprise applications + App registrations — for each: owner, credentials (secret/cert) + expiry, API permissions, last sign-in / last use (Entra sign-in logs for service principals + ID Protection workload identity risk where licensed).
2. Rules to enforce:
   - **No secret without expiry** (max 12 months, prefer ≤6; prefer certificate or federated credential / managed identity over secret).
   - **No ownerless app** with privileged permissions.
   - **No app with both** broad Graph/Azure permissions **and** an internet-reachable secret (in JS, repo, CI variable sprawl).
   - Unused app / unused credential (no sign-in in 90d) → disable credential, monitor 14d, remove.
3. Managed identities: assign the **minimum RBAC role on the minimum scope** (resource > resource group > subscription). A managed identity with Contributor on a subscription turns any SSRF on that app into cloud control — re-read 1.4 with this in mind.
4. Storage: Phase 6 completes this — disable shared-key authorisation where possible, SAS = short expiry + HTTPS + minimum permissions, never a service SAS with write/delete on a production container handed to a browser.
5. Vendor / SaaS identities: every vendor app identity gets an owner, a permission review date, and a revocation runbook step (PB-A7). The >2,250-tenant lesson is: revoking the vendor identity in *your* tenant must be a rehearsed, <1-hour action.

### 2.6 Password spray surface reduction
1. Entra > Protection > Password protection: enable **Microsoft Entra password protection** (cloud + on-premises agents if hybrid), custom banned password list (company, product, season, local terms).
2. Smart Lockout tuned (do not set so aggressively that ARTEX can lock out your estate — denial-of-service via lockout is a real trade-off; use Entra’s defaults as the starting point and review spray incidents before tightening).
3. Remove / disable stale accounts, disable accounts with no sign-in in 90d pending owner review, and ensure **no internet-facing basic-auth endpoint** remains (Exchange, legacy VPN, basic-auth App Service publishing — cross-check Phase 1.2).
4. Helpdesk: password/MFA reset requires verified identity (manager callback / video ID / ticket) — never on the strength of a chat/call alone. Log every helpdesk reset; A7/A11 correlation watches the window after a reset.

**Phase 2 exit test:** test user cannot use legacy auth, cannot consent a test app without admin workflow, cannot activate a PIM role without MFA+justification, and a test high-risk simulation (or historical risky sign-in) shows the risk policy enforcing — all recorded.

---

## PHASE 3 — ENDPOINT / RUNTIME HARDENING (DEFENDER FOR ENDPOINT + INTUNE)

### 3.1 Onboard everything, prove it daily
1. Defender portal > Settings > Endpoints > Onboarding: download Intune/GPO onboarding package.
2. Intune > Endpoint security > Endpoint detection and response: policy EDR = Onboard, assign Ring 0 → all. Servers via Defender for Servers / GPO / onboarding script per platform process.
3. Daily until 100% in scope: Defender > Assets > Devices, filter onboarding status ≠ Onboarded + sensor health ≠ Healthy. Chase owners. **Un-onboarded = no EDR block, no AIR, no isolation, no disruption action, no hunting telemetry.** That sentence is the business case.
4. Coverage KPI (Phase 9): onboarded + healthy / total in-scope assets. Report it next to every other KPI — a 70%-covered estate does not have machine-speed defence.

### 3.2 Baseline Defender settings
Intune > Endpoint security > Antivirus — create `MDE-Baseline-MachineSpeed-v1`:
- Real-time protection ON, Cloud protection = Advanced/High, MAPS = Advanced, PUA = Block, Behaviour monitoring ON, IOAV ON, **Network Protection = Block**, **Tamper Protection = ON**.
Defender portal > Settings > Endpoints > Advanced features:
- **EDR in block mode = ON** (allows Defender to block malicious behaviour on devices where a non-Microsoft AV is primary — verify applicability in your estate).
- **Automated Investigation & Remediation (AIR)** — see 3.3.
- Tamper Protection = ON (tenant-level), Microsoft Defender for Cloud Apps integration = ON, Microsoft Defender for Identity integration = ON.
Assign Ring 0, verify Defender > Configuration management shows Compliant per setting, expand rings.

### 3.3 AIR levels — full-auto in rings, with eyes open
1. Defender portal > Settings > Endpoints > Advanced features / Automation levels (path varies — search Settings for “automation”): set device groups in this order:
   - Ring 0 device group: **Full — remediate threats automatically**.
   - After 14 days reviewing AIR actions in Defender > Actions & submissions / Action Center (what did it remediate, anything business-impacting?): move Ring 1, then workstations, to Full.
   - Servers / CriticalServers device group: start at **Semi — require approval for core folders / remediate** (wording varies) or Full only for a defined server subset your platform team approves. Record the decision — do not leave servers at “no automation” by default and call it caution; that is a gap, name it.
2. Weekly AIR review is mandatory while rings advance. AIR + Attack Disruption (Phase 4) are complementary: AIR remediates files/processes from investigations; disruption contains devices/users/IPs at incident level.

### 3.4 ASR rules — Audit 7–14 days, then Block, tuned for ARTEX
Intune > Endpoint security > Attack surface reduction — create `ASR-MachineSpeed-v1`, set all to **Audit** for Ring 0/1 first, review `DeviceEvents | where ActionType startswith "Asr"` daily, add **per-rule** exclusions only for documented business apps, then flip rule-by-rule to **Block** (48h per ring).

Priority ASR rules for the ARTEX chain (use the portal’s rule names; GUIDs are in Intune/Defender documentation — verify per rule in your tenant rather than copying GUIDs from a guide):
| ASR rule | Why for ARTEX | Typical FP conversation |
|---|---|---|
| Block credential stealing from LSASS (lsass.exe) | Breaks Stage 6 credential access | Some legacy AV/backup agents — test, exclude narrowly |
| Block process creation originating from PsExec and WMI commands | Breaks Impacket-style lateral execution | Admin tooling that uses PsExec/WMI — move admins to approved tooling / PAWs |
| Block Office applications creating child processes | Shell/download spawned from Office | Macro-heavy business apps — one exclusion conversation, documented |
| Block executable content from email client / webmail | Payload delivery | Low — flip early |
| Block JavaScript / VBScript from launching downloaded executable content | Script-to-payload chain | Legacy intranet scripts |
| Block execution of potentially obfuscated scripts | ARTEX worker scripts / PowerShell obfuscation | Signed admin scripts — require signing, exclude by signer/path narrowly |
| Block Win32 API calls from Office macros | Macro exploitation | Macro estate — pair with macro policy |
| Block persistence through WMI event subscription | Quiet persistence | Monitoring agents that use WMI subscriptions — document |
| Block untrusted / unsigned processes from USB | Peripheral implant path | Low on servers |
| Use advanced protection against ransomware | Follow-on impact | Test with backup/encryption tooling |
| Block abuse of exploited vulnerable signed drivers | BYOVD escalation | Old hardware drivers — vulnerability mgmt follow-up |
| Block Adobe Reader / browser creating child processes (where offered) | Browser/PDF → shell (A4-adjacent) | PDF workflows |

**ARTEX-specific endpoint notes (ASR does not do all of this — pair with 3.5/3.6):**
- `curl.exe / wget / netcat (nc.exe) / certutil / bitsadmin` downloading executables/scripts is a **detection (A3) + Network Protection block** problem first; ASR alone will not stop a signed LOLBin. Do not claim ASR coverage for LOLBin downloads in your assurance reporting.
- PowerShell: enable **Script Block Logging (4104) + Module Logging + Transcription**, **4688 include command line**, Constrained Language Mode via App Control for standard users where your estate supports it, and remove PowerShell v2.

### 3.5 Application control — WDAC / App Control for Business (staged)
Stage A (detect): A3/A6/A14 detections + Defender recommendations inventory every unsigned / user-writable-path executable in use.
Stage B (enforce, per ring): Intune > Endpoint security > Application control / Devices > Configuration (AppLocker for simpler estates):
- Deny execution of unsigned binaries from user-writable paths (`Downloads`, `AppData`, `Temp`, `ProgramData` user-writable subpaths) for standard users.
- Allowlist tunnel / remote tools: corporate RMM only (cross-ref `ApprovedRMM`); Chisel, SoftEther, unapproved VPN/tunnel clients = deny for standard users (detection A14 remains for admins/servers).
- Mode Audit → Enforced per ring. Acceptance test per ring: standard user cannot run a harmless test binary copied to Downloads under a tunnel-tool name; approved business apps still run.

### 3.6 Server / web-server runtime specifics
- Web server processes (`w3wp.exe`, `java.exe` for JSP estates, `php-cgi`, Node) run as **least-privilege service identities**; those identities cannot write to executable web content, cannot run `cmd/powershell/curl` to arbitrary egress (Phase 5), and cannot read unrelated app secrets.
- Servers: separate ASR/App Control policy (Ring 3), Controlled Folder Access audit→block for data folders, and **no interactive browsing / email** on servers (a server with a browser is an ARTEX client and a target at once).
- Logging on servers: Sysmon if you use it (Events 1, 3, 7, 11, 13) or Defender telemetry verified — A4/A6 depend on process + network + service-creation telemetry existing *before* the incident.

### 3.7 Remove standing local admin
Intune > Endpoint security > Account protection: Windows LAPS (cloud backup to Entra, unique per device, rotation on use), remove users from local Administrators (keep LAPS admin + break-glass IT group), Intune Endpoint Privilege Management for JIT elevation where licensed.

**Phase 3 exit test:** Ring 0 device shows: onboarded + healthy, Tamper Protection on, EDR block on, AIR level as designed, ASR audit/block states as designed, test LOLBin download simulation (V3) generates telemetry in Advanced Hunting within 15 min.

---

## PHASE 4 — DEFENDER XDR AUTOMATIC ATTACK DISRUPTION — CONFIGURE IT DELIBERATELY

> **What it is:** Incident-level, high-confidence (Microsoft cites ~99% confidence design intent — treat that as Microsoft’s design claim, not your measured tenant rate; measure your own false-contain rate in Phase 9) automated response in Defender XDR. When it fires on a qualifying incident, it can take containment actions across the products deployed in your tenant while the incident is still unfolding.
>
> **Actions (verify availability in your tenant — preview status changes):**
> - **Contain device** (Defender for Endpoint)
> - **Contain IP** (Defender for Endpoint / network indicators)
> - **Contain user** (Defender for Cloud Apps / Entra-related session controls as deployed)
> - **Disable user** (Defender for Identity for on-prem AD accounts; Entra actions via the deployed identity products)
> - **Revoke / suspend user in Entra ID**
> - **Isolate device — PREVIEW at time of writing, workstations only.** Do not design a server-isolation automation that depends on a preview workstation-only action. Servers go through PB-A3 approval + manual / EDR isolate action as your tenant supports it.
>
> **Prerequisites that actually decide whether it works:**
> - Licensing: e.g. M365 E5/A5, or E3 + Defender Suite add-on, or standalone Defender for Endpoint P2 / Defender for Identity (and the other Defender products for their respective actions).
> - **Each Defender product must be deployed to execute its own actions.** Defender for Identity not deployed = no identity disruption action. Defender for Cloud Apps not connected = no app/session action.
> - **Device discovery must be Standard** for contain-device capability (verify: Defender portal > Settings > Endpoints > Device discovery).
> - All actions are **reversible in Action Center** — that reversibility is why Tier 0 automation is acceptable. Rehearse undo (4.4) before you need it.

### 4.1 Step-by-step configuration
1. Defender portal (`security.microsoft.com`) > **Settings > Microsoft Defender XDR > Automatic attack disruption** (portal path may sit under Settings > Microsoft Defender XDR > Account / Streaming — search Settings for “attack disruption” in your tenant and record the exact path in your runbook copy).
2. Review the tenant-level disruption settings: confirm attack disruption is **On** for the incident types / automation levels offered in your tenant. Where the portal offers granularity (e.g. automation level per action), start with Microsoft’s recommended / full automation for **workstation** scope, and a more conservative setting for server scope until Phase 9 trust data exists. Record every choice with a screenshot in the change record — “we turned it on” is not a configuration record.
3. **Scope / exclusions via device groups:** use the device groups from Phase 0.2. Apply exclusions only through the exclusion register (4.2) — never ad-hoc during an incident without a register row created the same day.
4. Confirm integrations: Defender portal > Settings — Defender for Identity sensor health (DC sensors healthy), Defender for Cloud Apps connector connected, Defender for Office 365 connected. Disruption is only as broad as the products actually reporting.
5. Confirm **Action Center** access + permissions: who in SOC can view, approve (where pending), and **undo** disruption actions (Security Operator / Security Admin roles as your RBAC defines). List names in the runbook. An undo permission nobody on shift holds is not an undo path.
6. Notifications: Defender portal > Settings > Microsoft Defender XDR > Email notifications / automation notifications — disruption actions notify SOC distribution + on-call. Test receipt.
7. Sentinel link: confirm Defender XDR incidents (including disruption status/actions) stream to Sentinel via the Defender XDR connector (Phase 0.5) so PB-A1 enrichment and PB-A8 notification can see them. If your Sentinel is in the unified portal, confirm the incident view shows disruption actions without tab-hopping during an incident.

### 4.2 Exclusion register — the guardrail that makes automation safe to turn on
Populate from Appendix B before enabling broad scope. Minimum Day-1 rows:
| Asset / group | Action excluded or approval-gated | Why | Compensating control |
|---|---|---|---|
| All Domain Controllers (`DomainControllers`) | Auto-isolate / auto-contain device | Domain-wide auth outage; DCs are contained by IR lead decision only | A5/A6 Critical detection + PB-A8 page + manual isolate runbook |
| Backup servers / backup infrastructure | Auto-isolate | Destroying your recovery path mid-incident helps the attacker | Segmentation (Phase 5) + Critical detection + approval containment |
| PKI / CA servers | Auto-isolate | Trust infrastructure outage | As above |
| `ServiceAccounts-NoAutoDisable` accounts | Auto-disable user | LOB outage; service compromise is handled by rotation + scoping (PB-A4 variant) | A11 monitoring + credential rotation runbook |
| `BreakGlass` accounts | Auto-disable / auto-contain user | Locking out emergency access during an incident | Any use = Critical (A11), vault + monthly test |
| Line-of-business critical servers (`CriticalServers`) | Divert to PB-A3 approval (do not silently exclude from detection) | Business impact needs a human decision, but detection must still fire at full severity | PB-A3 4h timeout-to-escalate |

Review the register monthly; every row expires in ≤90 days unless re-approved.

### 4.3 What disruption does NOT do (brief your leadership with this)
- It does not remediate web-app vulnerabilities, rotate a leaked storage key, remove an app secret added by an attacker, or fix an IDOR. Those are PB-A7 tasks.
- It does not fire usefully on products you have not deployed, devices you have not onboarded, or identities with no Defender for Identity / Entra signal.
- Preview actions may change, be scope-limited (workstations), or behave differently by region/tenant. Re-verify quarterly (Phase 9).

### 4.4 Action Center review / undo — rehearsed procedure
1. Defender portal > **Actions & submissions / Action Center > History**: filter by incident / time. Identify the disruption action (contain/isolate/disable/revoke), its target, time, and status.
2. Validate before undoing: check the Sentinel incident + PB-A1 enrichment — is this a false contain (approved scanner, red-team window, admin tooling) or a true positive someone wants reversed for convenience? Convenience is not an undo reason during an active incident; IR lead decides.
3. Undo: select the action > **Undo / Restore** as the portal offers for that action type (device un-isolate / user re-enable flows vary by action — follow the portal’s per-action undo, and for Entra disable/revoke also verify in Entra ID: account enabled, sessions state, CA evaluation). Record: who undid, when, why, incident number.
4. After any false contain: create a tuning record the same day — which signal fired, what exclusion/scope change (if any) prevents recurrence, expiry for that change. False contains without tuning records become “turn it off” pressure; tuning records become trust.
5. **Rehearsal:** in Validation V9, contain a test workstation via the approval path, then undo it via this procedure and time it. Target undo time in KPIs.

**Phase 4 exit test:** disruption settings recorded, exclusion register populated, Action Center undo rehearsed on a test device, SOC on-call list can name who can undo at 03:00.

---

## PHASE 5 — NETWORK / EGRESS SEGMENTATION: MAKE LATERAL MOVEMENT AND EXFIL SLOW

Prevention will miss something. Segmentation decides whether a foothold is an incident or an estate-wide breach.

### 5.1 Workstation-to-workstation lateral block
1. Intune > Endpoint security > Firewall (and/or GPO for servers): inbound rules — **block workstation-to-workstation SMB (445), WinRM (5985/5986), WMI/RPC dynamic, RDP (3389)** except from PAW / admin subnet / approved management systems. Outbound equivalents where your firewall model supports workstation egress control.
2. Admin workstations (PAWs): separate device group + CA device condition for privileged access; admins administer from PAWs only — Impacket from a standard workstation then has neither the network path nor the credential.
3. Servers: admin shares (`ADMIN$`, `C$`) accessible only from PAW/management ranges; disable SMBv1 everywhere; require SMB signing as your estate supports.
4. Validate: from a Ring 0 workstation, a safe connectivity test (e.g. `Test-NetConnection <peer-workstation> -Port 445`) fails; from a PAW it succeeds. Record both. (Connectivity test only — no lateral-movement tooling in validation.)

### 5.2 Server egress default-deny (the anti-exfil / anti-ARTEX-egress control)
1. For each server segment / App Service VNet integration / Azure workload subnet: NSG + Azure Firewall / NVA + proxy design goal = **default-deny outbound internet**, allowlist only: required update endpoints, required SaaS/API destinations per app (from `InternetFacingApps` egress notes), Defender/EDR cloud endpoints, DNS to approved resolvers.
2. App Service: route app outbound through VNet integration + NAT Gateway / Azure Firewall where the architecture requires internet egress control; without VNet integration you have materially less egress control — record that as an architecture gap per app, do not pretend a config toggle fixes it.
3. Explicit blocks (servers and server-hosted apps must never resolve/connect to these patterns — enforce at DNS + firewall/proxy, detect in A8):
   - **webhook.site** and generic webhook / request-bin / OAST-style callback domains your threat intel maintains (rotating subdomains mean you block the pattern/category at DNS filtering, not one hostname at a time)
   - **api.db-ip.com** and IP-geolocation / IP-info lookup services from server processes (a server process looking up its own public IP via a third-party API is an ARTEX-style staging signal, not normal app behaviour — allowlist any legitimate app that genuinely needs one, by name)
   - File-transfer / paste / anonymous storage categories from servers, tunnel categories (see 5.4)
4. Workstations: egress via proxy / Defender Network Protection + Cloud Apps controls — less strict than servers, but tunnel/paste/file-transfer categories still filtered for standard users.

### 5.3 DNS filtering + logging
1. All endpoints/servers resolve via approved DNS with filtering (Defender / your DNS security provider / Azure DNS + firewall DNS proxy as designed): categories blocked — newly-registered domains, OAST/webhook, tunnelling, known C2 (TI feed).
2. DNS logs (query, source device/process where available, verdict) forwarded to Sentinel / huntable in Defender (`DeviceNetworkEvents` covers much endpoint DNS/connection telemetry — verify what your DNS layer adds beyond it).
3. DoH/DoT bypass: block known public DoH resolvers from endpoints except your approved resolver path, as your network design supports — otherwise DNS filtering is decorative.

### 5.4 Tunnel detection and control (Chisel / SoftEther / generic)
- **Prevent:** App Control deny for standard users (Phase 3.5); servers run only approved binaries (allowlist where feasible); egress default-deny (5.2) removes most tunnel destinations.
- **Detect:** A14 — tunnel binary execution, tunnel-like long-lived outbound connections to uncommon ports/domains, DNS tunnelling patterns (long/high-entropy subdomains at volume).
- **Respond:** tunnel execution on a server = High minimum; tunnel + any A3–A6 signal on same host = Critical + PB-A2/PB-A3.

### 5.5 Proxy / TLS reality check
Encrypted egress limits content inspection. Do not design detections that require seeing inside TLS you do not terminate. Your durable signals are: destination, velocity, volume, process, identity, and sequence — which is why A8 is built on `DeviceNetworkEvents` / firewall / proxy metadata, not payload content.

**Phase 5 exit test:** pilot server cannot reach a test webhook.site URL or an unlisted internet destination (blocked + logged), can still reach its allowlisted API + update endpoints, and workstation-to-workstation 445 fails as designed.

---

## PHASE 6 — CLOUD / AZURE HARDENING

### 6.1 Defender for Cloud — turn it on, work the recommendations
1. Azure portal > Microsoft Defender for Cloud > Environment settings: enable Defender plans for in-scope subscriptions — Servers, App Service, Storage, SQL/Databases, Key Vault, Resource Manager, APIs where licensed/applicable.
2. Defender for Cloud > Recommendations: triage by severity + internet exposure first (this is your cloud Phase 1 list): public storage, management ports open, missing endpoint protection, weak TLS, secrets findings.
3. Regulatory compliance / secure score is a reporting view, not the work queue — work the recommendations, report the score.

### 6.2 Kudu/SCM — cloud confirmation of Phase 1.2
Re-verify from Defender for Cloud + Azure Resource Graph / portal review quarterly: no production App Service with anonymous SCM reachability, basic publishing auth disabled or exception-dated, remote debugging off. New apps inherit via Azure Policy (6.5) — manual review alone does not scale.

### 6.3 Storage, SAS, and keys
1. Storage accounts: **disable shared-key authorisation** (`allowSharedKeyAccess = false`) where your workloads support Entra ID auth — pilot first, storage-key-dependent legacy apps are the FP conversation. Where shared key must remain: rotate keys on a schedule + on any suspicion, and alert on key-based access from unexpected identities/networks (A13).
2. **Public network access / firewall:** storage for sensitive data = private endpoint / selected networks, public blob access = disabled unless the container is designed public.
3. SAS policy: user-delegation SAS preferred, expiry **hours not months**, HTTPS only, minimum permissions, never embed a write SAS in a client/JS. Defender for Storage (malware scanning / sensitive data discovery where licensed) on upload-receiving accounts (ties to Phase 1.3).
4. Key Vault: purge protection + soft delete on, firewall/private endpoint for sensitive vaults, no vault secrets in app config in plain text (use Key Vault references / managed identity), alert on secret-list/get bursts (A13).

### 6.4 Managed identity + cloud RBAC hygiene
- Quarterly access review (Entra ID Governance / Azure RBAC review): subscription Owner/Contributor grants, managed identity role assignments, dormant assignments. Remove standing human Owner where PIM for Azure roles can replace it (Phase 2.3).
- Defender for Cloud JIT VM access (where used) or Azure Bastion / PAW pattern for VM admin — no standing public RDP/SSH.

### 6.5 Azure Policy guardrails (so Phase 1/6 do not drift)
Assign (audit first, then deny where safe) built-in / custom policies for: App Service — disable basic publishing auth, require FTPS only, remote debugging off; Storage — disable public blob access, disable shared key (audit first); Key Vault — purge protection; SQL — public network access disabled / minimum TLS. Record policy assignment scope + exemptions in the exclusion register pattern (dated, owned).

### 6.6 Defender for Cloud Apps — session and app governance
1. Defender portal > Cloud Apps: connect Office 365 + Azure + key SaaS. Enable app governance / OAuth app policies: alert/block on over-privileged OAuth apps, unverified publisher + broad scopes, apps consented by many users suddenly (ties to A11).
2. Session controls (Conditional Access App Control) for sensitive web apps where licensed: download controls / DLP for unmanaged devices. Pilot — session controls break workflows if rushed.
3. Cloud discovery: review shadow IT / shadow AI tools found in discovery in Phase 9 governance — an unapproved AI/agent tool with tenant data is tomorrow’s workload-identity problem.

**Phase 6 exit test:** Defender for Cloud recommendations for in-scope subscriptions have owners/dates, a test storage account with shared key disabled still serves its pilot workload via Entra auth, and SAS issued in the pilot expires in hours and cannot be replayed from an external network if network rules deny it.

---

## PHASE 7 — DECEPTION: CANARIES, HONEYPOTS, TARPITS, FAKE WINS

Microsoft recommends deception for ARTEX-class agents because an autonomous agent will touch things a careful human would question — and every touch is high-fidelity signal. Deception is detection, not a toy. Safety rules first.

**Safety rules (all mandatory):**
- No production data, no real credentials that grant real access, no production customer information in any decoy. Canary credentials must be **unique, monitored, and grant nothing** (or grant access only to an isolated decoy).
- Decoys are isolated: honeypot hosts/apps in a segmented subnet/VNet with no route to production data, egress monitored and restricted (a compromised honeypot must not become a pivot).
- Legal / privacy / HR review for employee-facing canaries (e.g. canary files on file shares) per your organisation’s policy. Document approval.
- Every canary has an owner, an inventory row, and a “what happens when it fires” runbook step (A12 → PB-A2). An unowned canary that fires at 03:00 and is ignored teaches you nothing.

### 7.1 Canary credentials / tokens
1. Create canary identities: a disabled-or-decoy Entra user, a fake service-principal secret, a fake storage SAS / API key — each placed in **exactly one** monitored location (a decoy config file on a decoy share, a decoy repo, a decoy app config) and nowhere legitimate. Any authentication attempt with it = A12 Critical.
2. Implementation note: the credential must be *plausible and discoverable by enumeration/scraping* (that is the point) but *useless*: e.g. an Entra account with no licences/permissions, sign-in blocked by CA except for the alert path your SOC designs — **test carefully with your identity team so the canary alerts without ever granting a session.** If you cannot design that safely in your tenant, use a honeypot-app canary (7.3) instead of an identity canary. Do not improvise a live credential.
3. Rotate / re-place canaries quarterly; a canary nobody re-checks may have been copied into a wiki.

### 7.2 Canary files / records
- Decoy files with canary names (`backup-passwords.xlsx`-style, per your policy approval) on selected shares / decoy app storage, monitored via Defender / CloudAppEvents / storage logs. Open/read/copy = A12.
- Canary database record / API object: a unique object ID in an enumeration-prone API whose retrieval by any normal user should never happen — sequential IDOR sweeps that hit it prove enumeration (feeds A2/A12). Coordinate with the app owner so the object returns no real data.

### 7.3 Honeypot app / host (Sentinel deception where available)
1. Check what deception capability your tenant/licence offers (Microsoft Sentinel deception / Defender deception features change — verify in Content Hub / Defender settings, record what you actually deployed).
2. Deploy a decoy internet-adjacent app/host that mimics a peripheral system (the kind ARTEX scans for): plausible login page, no real back-end data, full logging to Sentinel, segmented (Safety rules). Any interactive login attempt / upload / SCM probe against it = A12 + PB-A1 enrichment.
3. Internal honeypot: a decoy host/share/AD object (e.g. a decoy file server with no production role) that normal discovery should never touch — enumeration bursts (A5) that include it upgrade severity.

### 7.4 Tarpits and fake wins (concept — implement at WAF/API edge with platform team)
- **Tarpit:** for sources exhibiting A2 behaviour (high-velocity varied probing from an unauthenticated source), the edge can progressively slow responses / serve large decoy responses to waste agent time and budget while SOC is alerted. Implement only at WAF/Front Door/API gateway with a tested bypass for legitimate load testing / approved scanners (`ApprovedScanners`).
- **Fake win:** a decoy endpoint that returns a plausible “success” (e.g. a fake token with no validity, a decoy dataset with canary records) so an automated chain believes it succeeded and moves to a monitored next step, instead of escalating to a real target. **Design constraint:** the fake win must never return real data, never grant a real session, and must alert on first use. This is an advanced pattern — pilot it on one decoy app (7.3) before considering it anywhere near production, and get app-security review.

**Phase 7 exit test:** V11 canary-touch test fires A12 Critical, triggers PB-A2 path, and the SOC can state what the canary grants (nothing) and where the decoy is segmented.

---

## PHASE 8 — DETECTION PACK A1–A14

### 8.0 Placement rules — read before creating any rule

- **Defender XDR Custom Detection Rules** (Defender portal > Advanced Hunting > Create custom detection): near-real-time on endpoint/identity tables, can take automatic response actions on device/user. Use for single-signal, high-fidelity endpoint rules (A3, A4, A6, A10, A14 Defender copies).
- **Sentinel Near-Real-Time (NRT) rules:** run **every minute on the previous minute’s ingested data**, with roughly a **~2-minute built-in delay** in practice. Limit at time of writing: **50 enabled NRT rules per customer** (older documentation said 20 — this guide uses 50; **verify the limit shown in your tenant** before planning). Max **30 alerts per run**. Constraints in practice: single-table / simple KQL, threshold logic must be **inside the KQL itself** (the rule threshold pattern differs from scheduled rules). **Spend the NRT budget only on high-value, fast events** where a 5-minute scheduled rule materially changes the outcome. Current NRT spend in this pack: A1 (optional — see note), A8, A12. Keep a register: NRT rules used / 50.
- **Sentinel Scheduled — 5-minute minimum frequency/delay:** the fastest scheduled cadence. Use for cross-source correlation that NRT cannot express (joins, watchlists) where 5–15 min is acceptable (A1 primary, A5, A7, A11, A13).
- **Sentinel Scheduled — correlation (15 min–6h):** slower, richer joins, retro-correlation (identity persistence after endpoint alert, multi-stage progression). Not every ARTEX rule should chase NRT — a correlation that fires reliably at 15 min beats an NRT rule that cannot join the tables it needs.
- **Table availability depends on connectors/licences.** `Device*` tables require Defender XDR connector / Advanced Hunting. `SigninLogs`/`AuditLogs` require Entra diagnostic settings to Sentinel (or use Defender/Entra hunting equivalents). `CloudAppEvents` requires Defender for Cloud Apps. `AzureActivity` requires the Azure Activity connector / diagnostic settings per subscription. `W3CIISLog` is for IIS / on-prem / VM-hosted web logs ingested via AMA — most Azure App Service estates will use **`AppServiceHTTPLogs`** instead. **Check which web-log table actually has rows in your workspace before creating A2/A9** (`search "scm" ` / run a 24h count per table). A rule on an empty table is a blind spot with a green tick.
- **Entity mapping is mandatory:** Account, Host, IP, URL, FileHash as the query outputs them (rename with `| extend` if needed). Without entities, SOAR cannot act and Attack Disruption correlation suffers.
- **Thresholds below are starting values to baseline**, not universal truths. Run each rule in hunting first over 7–14 days, record counts, then enable. Note baseline + change in the rule description.
- **Approved scanner handling (all rules):** exclude / de-severity **only** when source IP **and** service account **and** approved window all match `ApprovedScanners`. A scanner IP alone is not an exclusion — ARTEX can run from a cloud IP too.

### 8.1 Creating a rule — exact steps (pattern, repeat per rule)

**Sentinel NRT / Scheduled rule:**
1. Sentinel > Configuration > Analytics > Create > **NRT query rule** or **Scheduled query rule**.
2. General: Name (use A-numbers below), Description (paste Use + baseline note), Severity (per rule), MITRE ATT&CK tactics/techniques (per rule), Status = Enabled (after hunting baseline).
3. Set rule logic: paste KQL. For Scheduled: Run every / Lookback per rule, Alert threshold = results > 0 (threshold logic is in the KQL for NRT; for scheduled, keep threshold >0 and put counting logic in KQL too, for consistency). Suppression = Off (use grouping).
4. Entity mapping: Account (FullName/UPN), Host (HostName/DeviceName), IP (IPAddress/RemoteIP), URL, FileHash — match output column names exactly.
5. Incident settings: Create incidents = On, Alert grouping = group by Account + Host (+ IP where relevant) within 24h.
6. Automated response: attach via **Automation Rule** (Phase 9), not a one-off playbook link.
7. Review + create. Confirm in Analytics health + a forced test (Phase 9 Validation) — not just “rule enabled”.

**Defender XDR Custom Detection:**
1. Defender portal > Hunting > Advanced Hunting: paste KQL, Run, confirm required ID columns are present (DeviceId, AccountObjectId / ReportId as the portal requires for that table set).
2. Create detection: name (same A-number), frequency (Continuous where offered for high-fidelity rules, else 1h), severity, category, MITRE.
3. Impacted entities + Response actions per rule (noted per rule below). Scope = pilot device group while tuning (≤14 days), then all in-scope devices.

---

### A1 — Password spray against Entra ID
**Placement:** Sentinel Scheduled 5-min (primary, allows watchlist joins) + optional NRT copy if you have NRT budget and accept single-table simplicity — do not run both at full severity or you will double-incident; if you run the NRT copy, make the scheduled copy the correlation/incident-of-record and group them. **Severity:** High (Critical if any success). **MITRE:** T1110.003 Password Spraying, T1078 Valid Accounts. **Entities:** Account = UserPrincipalName, IP = IPAddress. **Automation:** PB-A1 always; PB-A4 if any success; PB-A8 if success on privileged/high-value account.
**Use:** ARTEX sprays are fast and broad: many distinct accounts, one/few passwords, from one/few IPs, high failure rate, then a success. Baseline threshold starting point: ≥20 distinct accounts, ≥20 failures, in 10 min from one IP.
> *[Redacted in public version — detection query / configuration detail withheld. Design intent is described in the surrounding text.]*
Tuning: exclude only `ApprovedScanners`-matched source+window (spray testing is rare — most “scanner” FPs here are actually VPN/NAT egress aggregating many users; if a NAT IP FP repeats, add user-agent / app diversity conditions rather than excluding the IP).

### A2 — High-velocity, widely-varied web / API probing
**Placement:** Sentinel Scheduled 5-min on web logs (or WAF/API-gateway logs if that is your richest source — placement follows the data). **Severity:** High (Medium for first tuning week). **MITRE:** T1190, T1595, T1083-like API discovery (map to Recon/Discovery as your tenant taxonomy requires). **Entities:** IP = CIpAddress / ClientIP, URL = CsUriStem / RequestUri. **Automation:** PB-A1; PB-A5 (egress/IOC block) if probing progresses to A3/A9 on same source.
**Use:** the Microsoft behavioural signature — burst, variety, repeated variations, fast progression. Starting thresholds: ≥100 requests, ≥30 distinct paths, ≥10 distinct status-code/path combinations, in 5 min from one IP against one app, with 4xx share >40%. Adjust per app — a busy public API will need per-app baselines (join `InternetFacingApps`).
> *[Redacted in public version — detection query / configuration detail withheld. Design intent is described in the surrounding text.]*
Tuning: legitimate load tests / approved scanners (full `ApprovedScanners` match), search-engine crawlers on public content (allowlist by verified crawler ranges + path pattern, never by user-agent alone), health checks (single path, low variety — should not meet DistinctPaths).

### A3 — curl / wget / netcat downloads a RAT, script, or web shell
**Placement:** Defender XDR Custom Detection (Continuous) + Sentinel Scheduled 5-min copy for incident/SOAR. **Severity:** High (Critical if initiating process is a web server process — that join is A4). **MITRE:** T1105 Ingress Tool Transfer, T1059. **Entities:** Host = DeviceName, Account = AccountName, URL from command line where extractable. **Defender response:** Run AV scan + Collect investigation package (isolate via A4/disruption correlation, not on a developer curl alone). **Automation:** PB-A1, PB-A5 retro-hunt.
> *[Redacted in public version — detection query / configuration detail withheld. Design intent is described in the surrounding text.]*
Tuning: developers / CI agents downloading tools is the FP class — scope by device group + account + destination allowlist for build agents (documented, dated), never a tenant-wide curl exclusion.

### A4 — Web shell: web server / app process spawns shell or transfer tool
**Placement:** Defender XDR Custom Detection (Continuous). This is one of the highest-fidelity rules in the pack. **Severity:** Critical. **MITRE:** T1505.003 Web Shell, T1059. **Entities:** Host, Account (service identity). **Defender response:** Isolate device (workstations) / for servers follow Phase 4 guardrail — alert + PB-A3 approval; Collect investigation package. **Automation:** PB-A1 + PB-A2 (workstation) or PB-A3 (server), PB-A8.
> *[Redacted in public version — detection query / configuration detail withheld. Design intent is described in the surrounding text.]*
Tuning: legitimate app behaviour that shells out (reporting, image processing) — fix the app or exclude the **exact initiating command-line + child pair** per device group, with an app-owner sign-off. A broad `w3wp -> cmd` exclusion defeats the rule.

### A5 — Credential access + directory enumeration burst (LSASS / Kerberoast / DCSync / mass AD enumeration)
**Placement:** Sentinel Scheduled 5-min correlation + Defender Custom Detection copy for the endpoint subset. **Severity:** Critical. **MITRE:** T1003.001 LSASS, T1558.003 Kerberoasting, T1003.006 DCSync, T1087 Account Discovery. **Entities:** Host, Account. **Automation:** PB-A1 + PB-A2/PB-A3 + PB-A4 (identity kill for the account) + PB-A8. Assume breach on a true positive; do not wait for a second signal to start IR, even if containment approval is pending.
> *[Redacted in public version — detection query / configuration detail withheld. Design intent is described in the surrounding text.]*
Tuning: vulnerability scanners, AD admin tooling, your own authorised testing — all handled by full `ApprovedScanners` match + PAW/admin-account scoping. An admin running enumeration from a PAW in a change window is a *documented expected hit*, still logged, severity lowered by the match — not silently excluded.

### A6 — Impacket-style lateral movement (admin$ + service creation)
**Placement:** Defender XDR Custom Detection (Continuous / 1h) + Sentinel correlation copy. **Severity:** Critical. **MITRE:** T1021.002 SMB/Admin Shares, T1543.003 Windows Service, T1572 (tunnel follow-on). **Entities:** Host (source + destination where available), Account. **Defender response:** Isolate source device (workstation scope), Mark user compromised. **Automation:** PB-A2/PB-A3 + PB-A6 retro-hunt.
> *[Redacted in public version — detection query / configuration detail withheld. Design intent is described in the surrounding text.]*
Tuning: SCCM/Intune/admin deployment that legitimately installs services remotely — scope to management systems + service accounts + windows; ARTEX lateral movement will not match all three.

### A7 — Persistence created (endpoint + scheduled/registry)
**Placement:** Sentinel Scheduled 15-min (grouping matters more than seconds here) + Defender copies per mechanism if you prefer. **Severity:** High. **MITRE:** T1547.001, T1053.005, T1543.003, T1546.003 WMI. **Entities:** Host, Account. **Automation:** PB-A1 + PB-A6; every A7 item becomes a PB-A7 eradication task — persistence found is persistence removed and verified.
> *[Redacted in public version — detection query / configuration detail withheld. Design intent is described in the surrounding text.]*
Tuning: software installs create Run keys legitimately — correlate with install change windows / msiexec parentage; persistence from a web-server or LOLBin parent is never tuned away.

### A8 — Egress to webhook / OAST / IP-lookup + large exfil pattern
**Placement:** Sentinel **NRT** (spend budget here — exfil in progress is a minutes problem) on `DeviceNetworkEvents` where that table is in Sentinel via XDR, otherwise Sentinel Scheduled 5-min + Defender Custom Detection copy. **Severity:** High (Critical if from a server or combined with A3–A6 on same host). **MITRE:** T1567 Exfiltration Over Web Service, T1041, T1071.001. **Entities:** Host, Account, IP = RemoteIP, URL = RemoteUrl. **Automation:** PB-A1 + PB-A5 (IOC/egress block) + PB-A2 if server + large volume.
> *[Redacted in public version — detection query / configuration detail withheld. Design intent is described in the surrounding text.]*
Tuning: legitimate webhook integrations (CI, monitoring) — allowlist by **destination + initiating process + app owner** per device group. A browser on a workstation hitting webhook.site for a developer test is a conversation; `w3wp`/a service account doing it is an incident.

### A9 — Kudu / SCM abuse on App Service
**Placement:** Sentinel Scheduled 5-min. **Severity:** High (Critical if command execution + A3/A4 follow-on). **MITRE:** T1190, T1059, T1133. **Entities:** Account (where authenticated), IP, URL. **Automation:** PB-A1 + PB-A6 retro-hunt on the app identity; Phase 1.2 lockdown task auto-created via PB-A7 checklist.
> *[Redacted in public version — detection query / configuration detail withheld. Design intent is described in the surrounding text.]*
Tuning: your CI-CD/deployment sources + platform admins in change windows (source IP + identity + window). Any anonymous or external SCM hit that reached the app should not exist after Phase 1.2 — if it does, the finding is the exposure, not just the request.

### A10 — Defender tampering / exclusion added
**Placement:** Defender XDR Custom Detection (Continuous). **Severity:** High. **MITRE:** T1562.001 Impair Defenses. **Entities:** Host, Account. **Defender response:** alert only (do not auto-isolate on tampering alone — admins do this too; tampering + any A3–A6 = disruption/correlation severity). **Automation:** PB-A1 (enrichment must include *what was excluded* — the exclusion path is often the payload folder; feed it to PB-A6).
> *[Redacted in public version — detection query / configuration detail withheld. Design intent is described in the surrounding text.]*
### A11 — Identity persistence: federation / consent / new secret on a privileged app, break-glass use
**Placement:** Sentinel Scheduled 5-min. **Severity:** Critical for federation + privileged-app secret; High for consent. **MITRE:** T1098, T1556, T1136-like app manipulation (map as your taxonomy requires). **Entities:** Account = InitiatedBy UPN, App = TargetResources. **Automation:** PB-A1 + PB-A4 variant (rotate/remove the added secret — approval-gated for service accounts) + PB-A8.
> *[Redacted in public version — detection query / configuration detail withheld. Design intent is described in the surrounding text.]*
Tuning: change windows + named identity admins lower severity only with a matching change record ID in the incident comment — the rule still fires. Identity persistence that “didn’t fire because admin” is how A11 fails in real incidents.

### A12 — Canary touch (credential / file / app / API object)
**Placement:** Sentinel **NRT** (spend budget — a canary touch has near-zero legitimate explanation and minutes matter) + Defender copy where the signal is endpoint file/process. **Severity:** Critical. **MITRE:** T1078 / T1005 / T1083 (per canary type). **Entities:** Account, Host, IP. **Automation:** PB-A1 + **PB-A2 Tier 0 auto-contain** (canary is the one detection where auto-contain on first fire is the designed default, subject to the same HighValueTargets/DC guardrail check) + PB-A8.
> *[Redacted in public version — detection query / configuration detail withheld. Design intent is described in the surrounding text.]*
Tuning: almost none — investigate every hit. The only expected hits are your own quarterly canary tests (V11), which are announced to SOC in advance and closed as validation, not FP.

### A13 — Cloud identity / API burst enumeration + key/SAS abuse (table-only)
| Item | Detail |
|---|---|
| Placement | Sentinel Scheduled 15-min correlation (`AzureActivity` + `SigninLogs` for service principals + Key Vault / Storage diagnostic logs where enabled) |
| Severity | High (Critical if burst + data-plane read of sensitive storage/Key Vault) |
| MITRE | T1580 Cloud Infrastructure Discovery, T1528 Steal Application Access Token, T1552.005-like cloud credentials (map per taxonomy) |
| Logic (build in hunting first) | One workload/human identity performs an abnormal burst in 10 min vs 14d baseline: distinct Azure resources enumerated, Key Vault secret-list/get count spike, storage blob list/read across many containers, or service-principal sign-ins from a new ASN/country across many resources/tenants. Starting heuristic: >200 distinct resource/object operations / 10 min for a non-admin identity, or any shared-key-authenticated storage access from an external IP. |
| Entities | Account (AppId/UPN), IP, Resource |
| Automation | PB-A1 + PB-A6; credential rotation via PB-A7 (approval if `ServiceAccounts-NoAutoDisable`) |
| Tuning note | IaC (Terraform/ARM) runs enumerate legitimately — match by identity + source + change window, and give IaC its own scoped identity so its baseline is separable. |

### A14 — Tunnel tool execution / tunnelling behaviour (table-only)
| Item | Detail |
|---|---|
| Placement | Defender XDR Custom Detection 1h + Sentinel Scheduled 15-min copy |
| Severity | High (Critical on a server, or with any A3–A6 on same host in 24h) |
| MITRE | T1572 Protocol Tunnelling, T1090 Proxy, T1105 |
| Logic (build in hunting first) | `DeviceProcessEvents` FileName / command line in (chisel, softether / vpnclient, nZucchini-like tunnel clients, `ssh -R`, `netsh interface portproxy`) **or** `DeviceNetworkEvents` long-lived outbound from a server process to an uncommon port/domain with regular beacon-like intervals. Starting point is the process rule — network-only tunnelling detection needs baselining and will FP on legitimate VPN/admin tooling until scoped. |
| Entities | Host, Account, IP/URL |
| Automation | PB-A1; PB-A2/PB-A3 if correlated |
| Tuning note | Approved admin tunnels / vendor support tunnels go in a dated register (like `ApprovedRMM` for tunnels) — tool + account + destination + expiry. |

### 8.2 Detection pack summary
| ID | Name | Placement | Severity | SOAR |
|---|---|---|---|---|
| A1 | Password spray | Sentinel Sched 5m (+opt NRT) | High/Critical | PB-A1, PB-A4 |
| A2 | High-velocity varied probing | Sentinel Sched 5m (web logs) | High | PB-A1, PB-A5 |
| A3 | LOLBin/RAT download | Defender Continuous + Sentinel 5m | High | PB-A1, PB-A6 |
| A4 | Web shell process spawn | Defender Continuous | Critical | PB-A2/A3, PB-A8 |
| A5 | Credential access + enumeration burst | Sentinel 5m + Defender copy | Critical | PB-A2/A3, PB-A4, PB-A8 |
| A6 | Impacket lateral (admin$+service) | Defender Continuous + Sentinel | Critical | PB-A2/A3, PB-A6 |
| A7 | Persistence created | Sentinel 15m | High | PB-A6, PB-A7 tasks |
| A8 | Webhook/OAST egress + exfil pattern | Sentinel NRT / 5m | High/Critical | PB-A5, PB-A2 |
| A9 | Kudu/SCM abuse | Sentinel 5m | High/Critical | PB-A1, PB-A6 |
| A10 | Defender tampering | Defender Continuous | High | PB-A1, PB-A6 |
| A11 | Identity persistence / federation / app secret | Sentinel 5m | High/Critical | PB-A4, PB-A8 |
| A12 | Canary touch | Sentinel NRT + Defender | Critical | PB-A2, PB-A8 |
| A13 | Cloud/API burst enumeration, SAS/key abuse | Sentinel 15m | High | PB-A1, PB-A6 |
| A14 | Tunnel tool execution | Defender 1h + Sentinel 15m | High | PB-A1, PB-A2/A3 |

---

## PHASE 9 — SOAR PACK PB-A1–PB-A8, AUTOMATION RULES, IR WORKFLOW, VALIDATION, OPERATIONS

### 9.0 SOAR setup — do once before building any playbook
1. Resource group: `rg-sentinel-soar` (reuse from Teams-vishing SOAR if it exists — same RG, new playbooks, do not create a parallel RG with a similar name).
2. Permissions: Sentinel > Settings > Playbook permissions — add the RG. Per playbook managed identity / API connections, grant: **Microsoft Sentinel Responder** (update incidents), **Defender for Endpoint** connection consent (isolate/collect actions — Defender admin authorises once), **Microsoft Entra ID** connection consent for revoke/disable/reset (Identity admin authorises once), Log Analytics read for watchlist/enrichment queries.
3. Build pattern for **every** playbook: Trigger (Sentinel incident via Automation Rule — preferred) → Get incident → Get entities (Account, Host, IP, URL, FileHash) → **guardrail check before any destructive action** → act → **Add comment to incident (what was done, timestamps, success/failure per action) + Update incident (status/tags/owner)**. A playbook that acts without writing back is forbidden.
4. Safety defaults for ALL playbooks: (a) test on test incident + test device/user first, (b) destructive actions sit behind approval **unless** the detection is A12 canary or Attack Disruption has already acted and PB-A2 is completing a defined reversible step for a non-guardrail asset, (c) every approval **times out in 4 hours to escalate, never to silent auto-approve** (same convention as Teams PB2).
5. Deploy method: Sentinel > Content Hub — Microsoft publishes templates for many building blocks (isolate machine, revoke sessions, adaptive-card approval, TI lookup). Install > deploy to `rg-sentinel-soar` > authorise connections > customise. Template + customisation beats blank Logic App for supportability.
6. Failure alerting: Azure Monitor alert on Logic App run failures in `rg-sentinel-soar` → SOC mailbox/Teams. A silently failing containment playbook is worse than no playbook.

### Guardrail table — applies to PB-A2, PB-A3, PB-A4 (check in code, in this order)
| Check (watchlist) | If match | Playbook behaviour |
|---|---|---|
| Host in `DomainControllers` | Any auto-isolate/contain request | **Never auto.** Divert to PB-A3 approval (IR lead only), PB-A8 page, comment the divert reason |
| Host in `CriticalServers` | Auto-isolate request | Divert to PB-A3 approval (SOC lead), no auto action |
| Account in `ServiceAccounts-NoAutoDisable` | Auto-disable request | **Never auto-disable.** Divert: rotate credential path (PB-A7 task, approval), scope/restrict, PB-A8 if Critical |
| Account in `BreakGlass` | Any disable/block request | **Never.** Comment + PB-A8 immediately (break-glass interference during an incident is itself an incident) |
| User/device in `HighValueTargets` | Disable/isolate request | Divert to PB-A3 approval (SOC lead), revocation of sessions (reversible, low-impact) may still auto-run in PB-A4 |
| Scanner match (`ApprovedScanners`: IP + account + window all match) | Any Tier 0 request | Suppress Tier 0, comment “approved scanner match”, lower severity per rule tuning — still log |
| None of the above + detection in Tier 0 set (A12; A4/A5/A6 workstation scope as you enable) | — | PB-A2 may auto-run reversible steps |

### PB-A1 — Enrichment (automatic, no approval, runs on EVERY A1–A14 incident)
**Use case:** SOC opens an incident already knowing device risk, user risk, app exposure, TI verdict, and whether the same source/actor hit anything else — instead of spending the first 30 min gathering it while ARTEX moves.
Steps:
1. Trigger via Automation Rule `AR-A-Enrich-All` (9.9). Get entities: Account, Host, IP, URL, FileHash, App/Resource.
2. Parallel branches:
   - **A — Device:** Defender connector — machine info, risk/exposure, onboarding/health, recent alerts, Attack Disruption status/actions for this incident (did disruption already contain something? Say so in the comment — duplicate manual containment wastes time).
   - **B — Identity:** Entra/UEBA — user/app info, ID Protection risk level, recent sign-ins (risk, location, app), PIM active assignments, service-principal recent sign-ins if the entity is a workload identity.
   - **C — TI:** Defender TI / TI connector lookup for IP/URL/Hash — include the Microsoft ARTEX TI context where the indicator matches a known campaign (source + date, not a copied blog list).
   - **D — Exposure:** Log Analytics query against `InternetFacingApps` — is the targeted app internet-facing, does it have upload/SSRF surface, who owns it?
   - **E — Scope seed:** quick counts (last 24h): same source IP across A2/A9, same account across A1/A11, same host across A3–A8. Return counts + top entities (full sweep is PB-A6).
3. Condition: if scope-seed counts show ≥3 distinct hosts/users/apps for the same source/actor, set Severity = Critical minimum, tag `multi-target-possible`, assign SOC lead.
4. Add formatted comment (A–E, each branch populated or explicitly “no data — connector/table”), update incident tags (DeviceRisk, IdentityRisk, TI verdict, AppExposure).
Test: test A3 incident — comment <5 min, all branches present.

### PB-A2 — Tier 0 auto-contain (reversible only, guardrail-checked)
**Use case:** minutes matter and the action is reversible: canary touch, web-shell spawn on a workstation, confirmed RAT download + lateral signal — contain now, human reviews the *result*, not the *request*.
**Eligible detections (enable incrementally):** A12 (default on), A4 workstation scope, A5/A6 workstation scope (enable after 30 days of PB-A1/PB-A3 trust data — leave off until then and record the date you enable each).
Steps:
1. Trigger via Automation Rule for eligible detections. Get entities.
2. **Guardrail check (table above) — first, always.** Any match → stop Tier 0, trigger PB-A3, comment the divert. No partial auto path for guardrail assets.
3. Actions (reversible only, in this order, each result checked):
   a. Defender connector: **Isolate machine** (workstation Host entity), comment = incident number. (If Attack Disruption already isolated it, detect that state, skip, comment “already contained by Attack Disruption at [time]”.)
   b. Defender connector: **Run AV scan (full)** + **Collect investigation package** (queued after isolation).
   c. Entra connector (for the involved user, if a human user is involved and not guardrail-listed): **Revoke sign-in sessions**. Do **not** disable the account in Tier 0 unless the detection is A12 or A5 with LSASS/DCSync evidence — account disable for A12/A5 is in-scope for Tier 0 only for standard users; when in doubt, revoke + PB-A3 for the disable decision.
4. Update incident: tag `tier0-contained`, comment every action + success/failure. **A failed isolate must page (PB-A8 path), not pass silently.**
5. Notify SOC (Teams card, informational — no approval needed, action already taken): “Tier 0 containment executed — review/undo in Action Center if FP” + undo pointer (Phase 4.4).
Test: V9/V11 — including the guardrail divert on a CriticalServers test host (expected: no auto-isolate, PB-A3 card arrives).

### PB-A3 — Approval-gated containment (High/Critical, servers, high-value, everything Tier 0 diverted)
**Use case:** one-click audited containment for assets where a wrong auto-action is a business incident — without making an analyst do raw admin work under pressure.
Steps:
1. Trigger via Automation Rule on Severity High/Critical (non-Tier-0 path) or by PB-A2 divert.
2. Post **Adaptive Card** (Teams connector: Post adaptive card and wait for response) to SOC lead / on-call channel: PB-A1 summary, guardrail reason (if diverted), exact actions proposed, Approve / Reject. **Timeout 4h → escalate to on-call + SOC lead, do NOT auto-approve, do NOT silently close.**
3. On Approve: execute the approved subset only — isolate/contain device (as tenant supports for servers), revoke sessions, disable user (if approved and not `ServiceAccounts-NoAutoDisable`/`BreakGlass` — those two remain hard-blocked even here; approver must use the rotation path in PB-A7 instead), collect investigation package, run AV scan.
4. On Reject/timeout: comment with name/time/reason, assign SOC lead, no destructive action.
5. Update incident with every action + result, tag `approval-contained` or `containment-rejected`.
Test: full run on test server-class host + test high-value user, including Reject and timeout paths (shorten timeout in test, restore to 4h).

### PB-A4 — Identity kill (confirmed identity compromise / token theft)
**Use case:** endpoint containment without identity eradication leaves the attacker a second front door. This playbook is the identity half of containment.
Steps (approval-gated for privileged/service accounts; standard-user path may run with PB-A2/PB-A3 approval):
1. Guardrail check: `ServiceAccounts-NoAutoDisable` / `BreakGlass` → stop, divert to rotation path (step 5) + PB-A8.
2. Entra connector: **Revoke all sign-in sessions / refresh tokens** for the account.
3. **Disable account** (standard user, approved) OR for a workload identity: **disable the exposed credential** (secret/cert) — not the whole app, unless the app itself is attacker-created (A11).
4. **Double password reset for token theft (human-timed, do not blindly automate the interval):** playbook performs reset #1 + revocation, creates a task for the analyst to perform reset #2 after eradication tasks (PB-A7) are checked off, with a session revocation between. Comment why: a single reset + old tokens is the classic failed recovery.
5. Service-account variant (approval, Identity + app owner): rotate secret/cert, scope permissions down to the pre-incident baseline (AuditLogs), remove attacker-added credentials (A11 items), monitor sign-ins for 14d at alert-on-any.
6. Remove identity persistence found by A11 for this account: new MFA methods/devices, consents, app credentials — listed as PB-A7 tasks, verified, not assumed.
7. Update incident: every identity action + result; tag `identity-killed`.
Test: test user end-to-end, including supervised MFA re-registration before hand-back (PB-A7).

### PB-A5 — IOC / egress block
**Use case:** stop the same source/destination hitting victim #2 while you work victim #1.
Steps (one approval card covering the batch, SOC approver):
1. Collect indicators from incident entities + PB-A1 TI branch: IPs, URLs/domains, file hashes, webhook/OAST destinations.
2. Defender indicators (via connector/API template): submit **File Hash = Block**, **URL/Domain = Block**, **IP = Block** (Network Protection / indicator enforcement — this is what makes the block enforce on endpoints). Set **expiry 90 days** on every indicator.
3. Firewall / DNS layer: create a task (or API action if your firewall is integrated) to block egress destinations at the network layer for server segments — endpoint indicators do not protect a non-Defender workload. Playbook comments the task; it does not pretend the network block happened if it only created a task.
4. Microsoft TI campaign IPs: only from the Defender TI article/feed (Threat Model note), submitted with source + expiry recorded in the comment.
5. Append indicators to a `BlockedIndicators-MachineSpeed` watchlist (create in Phase 9 setup if you do not have one) for detection reuse (A8 companion).
Test: block a test hash/URL, confirm a test device cannot execute/reach it, confirm expiry is set.

### PB-A6 — Retro-hunt & scoping (automatic hunt, human review)
**Use case:** one victim almost never means one victim — especially with a framework built to sweep. This playbook sweeps 30 days (or your retention, whichever is shorter — state the actual window in the comment).
Steps:
1. Trigger: Automation Rule on A4/A5/A6/A9/A11/A12, or manual from any High/Critical incident.
2. Parallel Log Analytics / Advanced Hunting queries (30d): same source IP (A2/A9 patterns), same file hash / download URL (A3), same account (A1/A5/A11), same webhook/OAST destination (A8), same app (A9 + A2 on that app), canary-adjacent enumeration (A5 burst tables).
3. Results >0: comment the full tables in the incident, create linked tasks per new host/user/app (“Scope-check: [entity]”), raise severity, PB-A8 if new Critical-scope entities appear. Do **not** auto-create separate incidents per hit — grouping keeps the investigation coherent; SOC splits if needed.
4. Results = 0: comment “Retro-hunt clean as of [time], window [Xd — retention-limited if <30d], queries: [list]”. A recorded negative is evidence.
Test: plant a test indicator on a second test device (harmless renamed test file / test log entry, SOC-agreed) and confirm PB-A6 finds it; also run once with no plant and confirm the clean comment format.

### PB-A7 — Eradication & recovery checklist (after containment, before closure)
**Use case:** prevents the classic failure — password reset, device handed back, persistence (endpoint *and* identity *and* cloud) still present.
Steps:
1. Trigger: manual when SOC marks “ready for recovery”, or Automation Rule on tag `tier0-contained` / `approval-contained`.
2. Create incident **Tasks** from the incident’s actual findings (not a generic list):
   - Every A7 persistence item (service/task/Run key/WMI) — remove + verify gone (re-run A7 query scoped to host).
   - Every A4 web shell / A3 implant file — remove, and close the entry point (Phase 1 item: upload/SSRF/SCM fix task assigned to app owner — eradication without entry-point closure is a re-infection appointment).
   - Every A11 identity item — attacker-added secret/cert/consent/MFA method/device/federation change — remove + verify in AuditLogs.
   - Every A10 exclusion/tamper — revert + verify Tamper Protection state.
   - Cloud: rotate any secret/SAS/key the compromised identity could reach (Phase 6 list for that identity).
3. Defender: confirm full AV scan clean, investigation package collected, AIR/disruption actions reviewed in Action Center.
4. Only when all tasks complete: (approved) **un-isolate / restore** via Phase 4.4 procedure, PB-A4 reset #2 (if token theft), supervised MFA re-registration, hand-back comment.
5. Incomplete after 48h → escalate to SOC lead (Teams card). Incident cannot close with open PB-A7 tasks without IR lead override + comment.
Test: run end-to-end on the PB-A2/PB-A3 test incident.

### PB-A8 — Critical notification (no destructive actions — safe to run instantly)
**Use case:** A5, A6, A11-federation, A12, multi-target, or any Tier 0 containment is a leadership event, not just a ticket.
Steps: Trigger via Automation Rule on Severity = Critical OR tag `multi-target-possible` OR any PB-A2 execution. Teams card + email to CISO distribution + SOC lead: PB-A1 summary, scope counts, containment status (disruption / Tier 0 / pending approval), undo contact. Notification only.

### 9.9 Automation Rules — wiring detections to playbooks (Sentinel > Automation > Create, in this order)
Automation rules execute top-down. Create in this order:
1. `AR-A-Enrich-All` — Condition: analytic rule name in A1–A14 (or All) → Run **PB-A1**, assign SOC queue, tag `enriched`. Always first.
2. `AR-A-Canary-AutoContain` — Condition: rule = A12 → Run **PB-A2**, tag `tier0-contained` (on success).
3. `AR-A-Tier0-Eligible` — Condition: rule in A4/A5/A6 AND scope = workstation (entity/device-group condition as your automation supports; if it cannot express device-group, let PB-A2’s guardrail + scope check do it — the playbook is the enforcement point, the rule is the trigger) → Run **PB-A2**.
4. `AR-A-Contain-High` — Condition: Severity High/Critical AND not already Tier 0 → Run **PB-A3**, owner = on-call.
5. `AR-A-Identity-Kill` — Condition: rule in A1 (with success) / A5 / A11 → Run **PB-A4** (approval path inside the playbook still applies).
6. `AR-A-Block-IOC` — Condition: rule in A2/A8 with TI-malicious verdict (tag condition from PB-A1 where your automation supports it; otherwise manual run of PB-A5 from the incident — record which you implemented) → Run **PB-A5**.
7. `AR-A-RetroHunt` — Condition: rule in A4/A5/A6/A9/A11/A12 → Run **PB-A6**.
8. `AR-A-Notify-Critical` — Condition: Severity Critical OR tag `multi-target-possible` → Run **PB-A8**.
After each: check Playbook permissions, fire a test incident, watch Automation rule history + Logic App run history. Any failed run alerts (9.0 step 6).

---

## IR WORKFLOW — MACHINE-SPEED INCIDENT (pin this in the SOC)

**0–15 min (Machine + triage in parallel):** Disruption / PB-A2 may already have contained — check Action Center + incident comments *first* (do not re-contain or undo in confusion). Read PB-A1. Confirm: entry point (A2/A9/A1?), host/user/app in scope, guardrail status. IR lead named. If A5/A6/A12: declare a major incident now, PB-A8 has likely fired — join the leadership bridge, do not wait for full scope.
**15–60 min (Contain + preserve):** Approve PB-A3 for anything pending. Run PB-A4 (identity) + PB-A5 (IOC/egress). Preserve **before** cleaning: investigation package, Defender incident timeline export, PowerShell 4104/transcription, web/API logs for the entry app, Entra sign-in/audit exports for involved identities, storage/Key Vault logs if cloud in scope. Start PB-A6.
**1–4 hours (Scope):** Work PB-A6 results. Manually check the planes rules miss: identity (A11 items for every involved user/app, even if A11 did not fire), mailbox (forwarding/rules if email in scope), cloud (new resources, role assignments, SAS issued), downstream (did a vendor/workload identity sign in anywhere else — the >2,250-tenant lesson: ask the vendor, check cross-tenant sign-ins). Decide: legal/regulatory/leadership notification (human decision, flagged here, not automated).
**4–24 hours (Eradicate):** PB-A7 task list, both planes + cloud + entry-point fix assigned. Reimage decision rule: LSASS/DCSync/NTDS access, service persistence on a server, dwell unknown or >7 days, or web-shell on a production app server you cannot fully account for = **reimage / redeploy from known-good**, do not clean in place.
**24–72 hours (Recover + monitor):** PB-A7 completion, reset #2, supervised MFA re-registration, restore/un-isolate via Phase 4.4, 14-day enhanced monitoring (alert-on-any A-rule for involved user/host/app identities), closure only with PB-A6 final sweep + PB-A7 complete (or IR lead override commented).
**Within 5 days (Post-incident):** Timeline from logs (not memory), which break in the kill-chain table failed/held, FP/FN tuning records, exclusion-register changes, KPI capture (MTTD, contain time, disruption/PB actions). File rule/playbook changes as change records, not edits in the heat of the incident.

### Evidence preservation checklist (attach to incident)
Defender investigation package ☐ | Incident timeline export ☐ | Device timeline ☐ | PowerShell 4104 + transcription ☐ | SigninLogs/AuditLogs export (involved identities, ±14d) ☐ | Web/API/WAF logs (entry app, ±7d minimum) ☐ | AzureActivity + storage/Key Vault logs (if cloud) ☐ | Action Center action list (disruption + SOAR, with undo state) ☐ | PB-A6 outputs (including clean results) ☐

### Undo / rollback for every automated action (summary — full procedure Phase 4.4)
| Automated action | Undo path | Verify after undo |
|---|---|---|
| Isolate / contain device (Disruption or PB-A2/A3) | Action Center > History > action > Undo/Restore | Device state = Connected in Defender, incident comment records who/why |
| Contain IP / IOC block (PB-A5) | Remove/expire Defender indicator; firewall/DNS task reversal | Test device can reach legitimate destination if block was FP; indicator list updated |
| Revoke sessions (PB-A4) | No undo (by design) — user signs in again with MFA | Sign-in succeeds, risk clear |
| Disable user (PB-A3/A4) | Entra ID > Users > Enable account (+ PB-A4 recovery steps) | Account enabled, CA evaluates, sign-in tested |
| Disable app credential / rotate secret (PB-A4/A7) | Issue new credential via app owner (old compromised credential is **never** re-enabled) | App sign-ins succeed on new credential, old credential sign-in fails |
| ASR / App Control block (Phase 3) | Per-rule exclusion (narrow, dated) or policy back to Audit | Policy state in Intune + device compliance view |
| CA / risk policy block (Phase 2) | Policy to Report-only (change record) or targeted exclusion (dated) | Sign-in logs show evaluation change |

---

## VALIDATION PACK V1–V12 — LAB / PILOT ONLY

**Rules for all validation:** written authorisation + change record; **lab tenant / lab hosts / pilot devices + test accounts only**; **do not run ARTEX itself against production** (and do not run it at all outside an isolated lab with no route to production data/identities); safe simulations only — renamed harmless test files, test accounts, connectivity checks, and configuration changes you immediately revert. Record pass/fail + time-to-detect + time-to-contain per case. Do not declare Phases 8–9 complete until V1–V12 pass (or a case is formally deferred with a reason).

| # | Safe simulation (lab/pilot) | Expected detection | Expected automated action | Pass criteria |
|---|---|---|---|---|
| V1 | Test-account password spray simulation against a **lab tenant** only: scripted failed sign-ins across ≥20 test accounts from one lab source. **Throttling warning:** keep volume at the minimum that meets A1 thresholds, use only accounts you own, stop on any production-account lockout signal — a spray test against a shared/production tenant can lock out real users and may breach provider terms. If you cannot isolate it, validate A1 on historical/synthetic log replay instead and record that choice. | A1 | PB-A1; PB-A4 path offered if a test success is included | A1 fires within 2× its 5-min cadence; no production account affected |
| V2 | From a lab host, run a benign high-velocity request script against your **lab app** (varied paths, harmless GETs, no payloads) at A2 thresholds | A2 | PB-A1 | A2 fires; approved-scanner match correctly suppresses when the same test runs inside an `ApprovedScanners` window |
| V3 | On a pilot device, use curl to download a harmless test file (e.g. an EICAR-style / vendor test file or a plain text file renamed with a script extension) from a lab web server | A3 | PB-A1 (+ AV scan if configured) | A3 fires with full command line; FP path for a build-agent device group is documented |
| V4 | On a **lab web server**, configure a test page/process that spawns `cmd /c whoami` via the app process (developer-assisted, lab only, no shell payload) | A4 Critical | PB-A2 (workstation/lab scope) or PB-A3 (server scope) + PB-A8 | A4 fires; containment path matches the host’s guardrail classification |
| V5 | On a pilot device, run safe recon commands only: `whoami /all`, `nltest /dclist:`, `net group` (read-only enumeration, no credential tooling, no LSASS access attempt) | A5 (recon subset — record that credential-access subset was **not** live-tested) | PB-A1 | A5 fires on the recon pattern; credential subset validated by historical replay / detection-content review, recorded as such — do not run credential-dumping tools “to test” outside a dedicated isolated lab with explicit approval |
| V6 | Create a test service + test scheduled task + test Run-key value on a pilot device, then delete all three | A7 (+ A6 service element if paired with the lab remote-exec simulation your team approves) | PB-A7 tasks created when run from an incident | All three persistence items listed; deletion verified |
| V7 | From a pilot server, attempt to reach a test webhook.site URL + an unlisted internet destination (browser/curl GET, no data sent) | A8 + Phase 5 block | PB-A5 task/comment | Request blocked at DNS/firewall **and** A8 fires; allowlisted destination still works |
| V8 | As a test admin in a change window, add a test secret to a **test app registration**, consent a test app, then remove both | A11 | PB-A1; PB-A4 rotation task path | A11 fires for both events; removal verified in AuditLogs |
| V9 | Approve PB-A3 on a test incident for a test workstation; then undo via Action Center (Phase 4.4) | — (workflow test) | Containment executes; undo restores | Timed: contain + undo both succeed; undo time recorded for KPIs |
| V10 | Reject a PB-A3 card; let a second card time out (shortened timeout in test, restored after) | — | No destructive action; escalation comment + reassignment | Zero actions executed; escalation visible |
| V11 | Touch each canary: attempt sign-in with canary identity (test context), open canary file, request canary API object / honeypot login | A12 Critical (each) | PB-A2 + PB-A8 | Every canary type fires; SOC can state what access the canary granted (none) |
| V12 | Add a test Defender exclusion (`Add-MpPreference -ExclusionPath` to a test folder) on a pilot device, then remove it; register a test MFA method on a test user | A10; A11/A7 companion | PB-A1 (exclusion shown in enrichment) | A10 fires with the exclusion path in the incident; exclusion removal verified |

---

## KPIs / TARGETS — REPORT MONTHLY, WITH COVERAGE

| KPI | Target (starting) | Note |
|---|---|---|
| MTTD — A4/A5/A6/A12 | **<5 min** from event (accounting for ingestion + NRT/scheduled cadence) | Measure event time → incident time, not alert email time |
| MTTD — other A-rules | <15 min | Per-rule report; a rule missing target is a placement/cadence review |
| Auto-contain time (Tier 0 / Disruption) | **<15 min** event → containment confirmed in Action Center | “Playbook ran” ≠ contained; confirm the action result |
| Approval-contain time (PB-A3) | <1h from card posted (in-hours); timeout/escalation rate reported | High timeout rate = on-call problem, not a reason to auto-approve |
| Defender onboarding coverage | 100% in scope; report actual % with every KPI pack | KPIs without coverage are misleading |
| % ASR rules in Block | 100% of Phase 3 list in Block for workstations by end of ring rollout; servers reported separately | Audit-stuck rules listed by name with reason |
| Standing privilege count | 0 except break-glass (2) + dated exceptions | Weekly count, trend down |
| NRT budget usage | Report used / 50 (verify tenant limit) | >80% = prioritisation review before adding rules |
| False-contain rate | <5% of auto/approval containments undone as FP (starting target — baseline your first 90 days, then tighten) | Every false contain gets a tuning record |
| Undo time (false contain → restored) | <30 min in-hours (rehearsed in V9) | Measure from FP decision, not from containment |
| Playbook failure rate | 0 silent failures; <2% run failures, all alerted | From Logic App run history |
| Retro-hunt completion | 100% of Critical incidents have a PB-A6 result (hit or recorded clean) | Audited at closure |

---

## BLIND SPOTS & HONEST LIMITS

- **Ingestion delay defeats NRT.** NRT rules run on *ingested* data. If a connector lags 20 min, your “1-minute” rule is a 21-minute rule. Measure ingestion delay per table (Phase 0 exit test), alert on connector health, and never quote NRT cadence to leadership without the ingestion number beside it.
- **Unmanaged / BYOD / un-onboarded assets** have no EDR, no disruption, no A3–A10 telemetry. ARTEX only needs one. Coverage KPI is the mitigation; network segmentation is the backstop.
- **Encrypted egress** limits content inspection (Phase 5.5). Destination/velocity/process/identity signals survive; payload signals do not. Do not buy or build detections that assume TLS you do not terminate.
- **Legitimate scanner / admin noise is real.** Vulnerability scanners, IaC, CI agents, and admin tooling legitimately resemble ARTEX stages. The answer is scoped matching (IP + account + window + tool), PAWs, and dedicated service identities — not broad exclusions, and not pretending the FP problem does not exist.
- **Preview status:** Defender auto-isolate is **preview, workstations only** at time of writing. Any design, SLA, or leadership commitment that assumes server auto-isolate via that action is built on a preview — re-verify quarterly and keep PB-A3 as the server path.
- **ARTEX forks / “PRO” / other frameworks:** name-based TI will miss variants. Behavioural detections (A2–A6, A8) are the durable layer; TI names are enrichment.
- **LLM / agent egress:** ARTEX-class tooling may call external LLM APIs. Your egress policy decides whether a compromised host/agent can even reach them — and your own approved AI tools need the same inventory/governance as any SaaS (Phase 6.6). Blocking “AI” as a category is not a strategy; inventory, identity, and egress per tool is.
- **Defensive AI agent risk (Copilot / Perception / third-party agents):** an agent that reads logs, web content, emails, or tool output can be **prompt-injected by attacker-controlled content in that data**. Rules: agent inputs are data, never instructions; agents get least-privilege, per-system identities (no shared service credential across systems); destructive actions require the same PB-A3 approval as any automation; agent actions are logged to the incident like a human’s. Microsoft Perception’s “Protect against a threat” workflow is **emerging / simulation-presented** (Threat Model) — pilot it in authoring/enrichment, measure it, do not delegate containment to it on trust.
- **Web-log blind spot:** if your apps do not send HTTP logs to a huntable table, A2/A9 do not exist. Verify rows, not connector ticks.
- **Identity signals lag too:** ID Protection risk, UEBA baselines, and service-principal sign-in visibility all have delays and licence dependencies. A5b/A13 thresholds must be baselined against what your tenant actually records.
- **Lockout denial-of-service:** spray defences (lockout, risk blocks) can be turned against legitimate users. Monitor lockout rates during A1 incidents; the attacker locking out your finance team during payroll is a successful attack even with zero compromises.
- **Retention is scope:** PB-A6’s 30-day hunt is only as real as your shortest relevant table’s retention. State the actual window in every retro-hunt comment.
- **This playbook does not replace backups, app-security testing, or vendor risk management.** It assumes those exist; where they do not, that is a finding to raise, not a gap to hide.

---

## ROLLBACK PLAN

Any phase can be rolled back without rolling back the whole programme. **Disable, do not delete** — keep the configuration + KQL in the change record.
| Layer | Rollback action | Where |
|---|---|---|
| Attack Disruption | Reduce automation level / narrow scope via device groups; restore Phase 0 export settings | Defender portal > Settings (Phase 4.1 path) |
| ASR / App Control | Policy back to Audit (per rule if one rule is the problem) | Intune > Endpoint security |
| AIR level | Device group back to previous automation level | Defender portal > Settings > Endpoints |
| Conditional Access / risk policies | Policy to Report-only or Disabled (change record; break-glass test after) | Entra > Protection > Conditional Access / ID Protection |
| App Service changes (SCM/basic auth/networking) | Restore per-app Phase 0 record; re-enable basic auth only as a dated exception if a deployment breaks | Azure portal > App Service |
| Storage shared-key disable | Re-enable per storage account (dated exception) if a workload breaks | Azure portal > Storage |
| Detection rule | Disable in Analytics / Custom detections (keep KQL in change record) | Sentinel / Defender portal |
| SOAR | Disable the **Automation Rule first** (stops triggering), then the Logic App if needed | Sentinel > Automation; Azure portal > Logic Apps |
| Egress / segmentation | Re-open the specific allowlist entry that broke a workload (narrow, dated) — never revert the whole default-deny for one app | NSG / Firewall / proxy change record |
| Indicators / IOC blocks | Expire/remove the specific indicator in Action Center / Defender indicators | Defender portal |

## TUNING LOOP (weekly SOC lead 30 min; monthly review)
- Weekly: per-rule FP rate + close reasons, playbook run failures, connector health + ingestion delay, un-onboarded count, ASR/App Control audit backlog, false-contain review, approval timeout review.
- Monthly: watchlist review (all eight — joiners/leavers, scanner windows, critical servers, internet-facing apps), exclusion register expiry sweep, indicator expiry sweep (PB-A5), break-glass test, standing-privilege count, NRT budget review.
- Quarterly: re-run Validation Pack, re-verify Attack Disruption action availability / preview status + NRT limits in tenant, Azure Policy drift review, canary rotation, tabletop including a **downstream/vendor identity** scenario and a **false-contain at 03:00** scenario.
- A rule closed as FP >30% for 2 weeks gets a tuning change record. A playbook that fails silently once gets a failure-alert fix before its next reliance. Tuning is a change record, not a shrug.

---

## APPENDIX A — WATCHLIST CSV SCHEMAS

Create each watchlist in Sentinel > Configuration > Watchlists with these columns (first column = search key where Sentinel requires one). Keep headers exactly as written in your CSVs so `_GetWatchlist` queries and playbook lookups do not break on a rename.

**HighValueTargets.csv**
> *[Redacted in public version — detection query / configuration detail withheld. Design intent is described in the surrounding text.]*
**DomainControllers.csv**
> *[Redacted in public version — detection query / configuration detail withheld. Design intent is described in the surrounding text.]*
**CriticalServers.csv**
> *[Redacted in public version — detection query / configuration detail withheld. Design intent is described in the surrounding text.]*
**ApprovedScanners.csv**
> *[Redacted in public version — detection query / configuration detail withheld. Design intent is described in the surrounding text.]*
> Example IPs above are documentation-range placeholders (TEST-NET) — replace with your real scanner sources. A scanner row only suppresses when IP + account + window **all** match.

**ApprovedRMM.csv** (reuse the Teams-vishing watchlist if it exists — extend, do not duplicate)
> *[Redacted in public version — detection query / configuration detail withheld. Design intent is described in the surrounding text.]*
**ServiceAccounts-NoAutoDisable.csv**
> *[Redacted in public version — detection query / configuration detail withheld. Design intent is described in the surrounding text.]*
**BreakGlass.csv**
> *[Redacted in public version — detection query / configuration detail withheld. Design intent is described in the surrounding text.]*
> **Never put a break-glass password or secret in a watchlist, CSV, or this playbook.** Vault location reference only.

**InternetFacingApps.csv**
> *[Redacted in public version — detection query / configuration detail withheld. Design intent is described in the surrounding text.]*
> Use the header names above exactly in your CSV and in any `_GetWatchlist` queries — a renamed column breaks lookups silently.

**BlockedIndicators-MachineSpeed.csv** (created in PB-A5 setup)
> *[Redacted in public version — detection query / configuration detail withheld. Design intent is described in the surrounding text.]*
## APPENDIX B — EXCLUSION REGISTER TEMPLATE

| # | Asset / group | Action excluded or approval-gated | Reason | Approver | Date added | Expiry (≤90d) | Compensating control | Review outcome |
|---|---|---|---|---|---|---|---|---|
| 1 | (example) SRV-BKP-01 | Auto-isolate | Backup / recovery path | SOC Lead | 2026-11-30 | 2027-02-28 | A5/A6 Critical + PB-A3 approval + segmentation |  |
| 2 |  |  |  |  |  |  |  |  |

Rules: no row without an expiry; no row without a compensating control; expired rows are removed or re-approved at the monthly review — they do not silently persist.

## APPENDIX C — PRE-FLIGHT CHECKLIST (complete before enabling Phases 4, 8, 9 at estate scope)

**Phase 0**
- [ ] Current-state exports saved (Defender, Entra CA, Intune, Sentinel, App Service)
- [ ] Licence / product-deployment gaps written in the gap register
- [ ] Rings + device groups created; device discovery = Standard verified where contain-device is intended
- [ ] All eight watchlists created and loaded (v0.1 minimum: DCs, critical servers, break-glass, service accounts)
- [ ] Exclusion register created
- [ ] Connector health green 24h; ingestion delay measured per key table; retention documented per table

**Phase 1–3**
- [ ] EASM / exposure list reconciled to `InternetFacingApps`; owners assigned
- [ ] SCM/basic-auth state recorded per internet-facing app (+ slots)
- [ ] Anonymous upload = none, or caged per 1.3 with an owner
- [ ] Legacy auth block + risk policies: report-only reviewed, enable dates set
- [ ] PIM eligible-only verified; standing privilege count recorded
- [ ] Onboarding coverage % recorded; ASR audit data flowing

**Phase 4**
- [ ] Attack Disruption settings screenshotted to the change record
- [ ] Exclusion register populated for DCs / backup / PKI / service accounts / break-glass
- [ ] Action Center undo permissions named for every shift (including 03:00)
- [ ] Undo rehearsed on a test device (V9 scheduled)

**Phases 8–9**
- [ ] Web-log table for A2/A9 verified to contain rows (table name recorded: __________)
- [ ] Service-creation `ActionType` values for A6/A7 verified in tenant (values recorded: __________)
- [ ] NRT budget: rules planned _____ / limit in tenant _____ (verified date: __________)
- [ ] Every A-rule baselined in hunting (7–14d counts recorded in rule descriptions)
- [ ] Entity mapping tested on every rule (SOAR can read Account/Host/IP)
- [ ] PB-A1 test comment <5 min with all branches populated or “no data” stated
- [ ] PB-A2 guardrail divert tested on a CriticalServers test host
- [ ] PB-A3 Reject + timeout paths tested
- [ ] Logic App failure alerting live
- [ ] Validation Pack V1–V12 scheduled in lab/pilot with owners + dates

---
*End of playbook. Companion work: Teams-vishing hardening pack at `~/workspace/teams-vishing-hardening/` (watchlists `ApprovedRMM`, `ApprovedITSupport`, `HighValueTargets` and the PB2 4-hour timeout-to-escalate convention are shared — keep the two packs’ guardrails in sync; when a watchlist schema changes, change it in both places in the same change record).*
*Facts flagged as uncertain / to verify in-tenant in this guide: Attack Disruption auto-isolate preview status and workstation-only scope; Sentinel NRT limit (50 used here, older docs said 20); exact portal paths for Attack Disruption / AIR settings (they move); `ActionType` values for service/task creation; web-log table and column names for App Service; Microsoft Perception maturity (emerging, simulation-presented in the 29 Nov 2026 post); Attack Disruption ~99% confidence (Microsoft design claim, not a measured tenant rate). Each is marked at the point of use — verify, record the verified value in your runbook copy, and date it.*
