# Splunk Boss of the SOC (BOTS) v3 — Investigation Portfolio

**Author:** Yazan Daseh
**Contact:** yazandaseh@gmail.com · San Diego, CA

Six evidence-backed security investigations run against Splunk's **Boss of the SOC (BOTS) v3** dataset — a ~2.08-million-event capture of a multi-front attack on a fictional company, Frothly. Every finding in this repo comes from an SPL query that was **actually executed in a live Splunk Enterprise instance** against the dataset, and every query's raw output is committed under [`evidence/`](evidence/) so any reader can re-run the query and diff the result.

## Dataset

| | |
|---|---|
| **Dataset** | Boss of the SOC (BOTS) **v3**, pre-indexed Splunk app (`botsv3_data_set`) |
| **Publisher** | Splunk (dataset authors: Ryan Kovar et al., 2018; CC0) |
| **Official source** | GitHub: <https://github.com/splunk/botsv3> |
| **Download used** | `https://botsdataset.s3.amazonaws.com/botsv3/botsv3_data_set.tgz` |
| **Size / integrity** | 335,251,397 bytes; MD5 `d7ccca99a01cff070dff3c139cdc10eb` — matches the value published in the official repo |
| **Content** | 2,083,056 events, 100 sourcetypes: Sysmon & Windows Event Log, AWS CloudTrail / GuardDuty / VPC Flow, Office 365 audit, Stream (DNS/HTTP/TCP…), Cisco ASA, osquery, Symantec EP, and more |
| **Index** | `botsv3` (searched with `earliest=0`) |

## Method — what was actually run

- **Splunk Enterprise 9.2.1** (Linux tarball, splunk.com) was installed in a Linux sandbox; the BOTS v3 app was dropped into `$SPLUNK_HOME/etc/apps` and Splunk was restarted, per the official instructions.
- All 14 queries in [`queries/queries.spl`](queries/queries.spl) were executed through the Splunk CLI (`splunk search … -output csv`), and the unedited CSV outputs are in [`evidence/`](evidence/).
- The Windows and AWS **technology add-ons were not installed**, so no field extractions came for free: Sysmon XML fields are pulled with **`rex`**, CloudTrail/GuardDuty JSON with **`spath` inside `eval`**, and VPC flow logs are parsed with an anchored `rex`. Every published query is therefore self-contained and runs on a stock Splunk + dataset install. Full reproduction steps: [`SETUP.md`](SETUP.md).

## Scenarios

| # | Investigation | Storyline | Headline finding |
|---|---|---|---|
| [01](scenarios/01-c2-beaconing-powershell.md) | Find the C2 | Frothly endpoints | `powershell.exe` on FYODOR-L and ABUNGST-L made **4,920 connections to 45.77.53.176:443** in ~2 hours (next-busiest external IP: 24) |
| [02](scenarios/02-fileless-powershell-persistence.md) | Fileless PowerShell & persistence | FYODOR-L | Implant launches from a **registry-staged Base64 payload**; scheduled task **`Updater`** (daily 18:45, SYSTEM) decodes a second payload from `HKLM\Software\Microsoft\Network debug` |
| [03](scenarios/03-masquerading-binary-struts-pivot.md) | Masquerading binary & internal pivot | FYODOR-L → web server | `iexeplorer.exe` (sic) in `C:\Windows\Temp\unziped\…`, spawned by PowerShell, exploits the **Struts `showcase.action`** app on 192.168.9.30 and attempts a **netcat reverse shell to 45.77.53.176:8088** |
| [04](scenarios/04-attacker-tradecraft-fyodor-l.md) | Attacker tradecraft | FYODOR-L | Local admin account **`svcvnc` / `Password123!`** created, **firewall disabled**, fodhelper UAC bypass, `hdoor.exe` scan of 192.168.9.1–50, data staged with `tar` |
| [05](scenarios/05-aws-guardduty-security-group-exposure.md) | AWS exposure | Frothly AWS | GuardDuty `Recon:EC2/PortProbeUnprotectedPort` on web instance i-0cc93bade2b3cba63 — probe from **122.112.243.11** reached SSH (flow logs: ACCEPT); IAM user **bstoll**, **no MFA**, opened **UDP 11211 to 0.0.0.0/0** on the same security group |
| [06](scenarios/06-o365-compromised-identity.md) | Compromised O365 identity | Frothly O365 | **fyodor@froth.ly** performed 7 of the tenant's 8 sensitive operations — mailbox permission grants, a **transport rule**, and a **mailbox search/export** — during the same window his workstation was beaconing |

The scenarios form one connected case: one operator, one workstation (FYODOR-L), one identity (Fyodor Malteskesko), three planes — endpoint, AWS, and Office 365.

## Skills evidenced

- **SPL:** `stats` (incl. `min/max(_time)` windowing), `eval`, `spath` (nested JSON incl. array indexing), `rex` (named captures over XML and fixed-format logs), `table`, `sort`, `convert ctime`, multi-term `IN (...)` filtering, subsearch-style iterative scoping (broad `stats` → suspect value → targeted breakdown)
- **Investigation method:** volume-anomaly triage, process-lineage reconstruction, cross-plane correlation (endpoint ↔ cloud ↔ SaaS audit), noise subtraction (restricting an audit log to rare high-impact operations)
- **Domain knowledge:** Sysmon Event IDs 1/3, MITRE ATT&CK mapping, GuardDuty finding anatomy, CloudTrail session/MFA analysis, Exchange/O365 audit operations, business-email-compromise patterns
- **Tooling:** Splunk Enterprise administration basics (app install, index verification, CLI search), dataset integrity verification (MD5)

## Repository layout

```
README.md          — this file
SETUP.md           — exact Splunk + dataset install/ingest steps used
queries/queries.spl — all 14 SPL queries, commented, in scenario order
scenarios/         — the six investigation write-ups
evidence/          — unedited CSV output of every published query
work/              — local scratch (downloads, exploration output); not part of the portfolio
```

## Honesty note

The BOTS v3 dataset is a synthetic training environment published by Splunk for exactly this kind of practice; the "attack" is a scripted scenario, not a real incident. What is real here is the work: the queries were written and executed by the author against the dataset in Splunk, and the findings are the queries' actual outputs, reproduced in `evidence/`.
