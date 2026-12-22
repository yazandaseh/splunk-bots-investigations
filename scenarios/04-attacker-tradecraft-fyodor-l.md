# Scenario 04 — Attacker tradecraft on FYODOR-L: new admin account, firewall off, internal scan

**Storyline:** Frothly (FYODOR-L) · **Data:** Sysmon Event ID 1 (process creation) · **ATT&CK:** T1136.001 (Create Account: Local Account), T1078 (Valid Accounts), T1562.004 (Impair Defenses: Disable or Modify System Firewall), T1087 / T1018 (Discovery), T1560 (Archive Collected Data)

## Question

Beyond the implant itself, what hands-on-keyboard actions did the operator take on FYODOR-L to entrench, evade defenses, discover the internal network, and stage data?

## SPL

```spl
index=botsv3 earliest=0 sourcetype="xmlwineventlog:microsoft-windows-sysmon/operational" "<EventID>1</EventID>" host="FYODOR-L" ("net.exe" OR "netsh.exe" OR "fodhelper.exe" OR "hdoor.exe" OR "tar.exe" OR "whoami.exe")
| rex field=_raw "Name='CommandLine'>(?<command_line>[^<]+)<"
| stats count BY command_line
| sort command_line
```

## Findings

All of the following process creations were observed on **FYODOR-L**, spawned in the implant's process tree (PowerShell lineage):

| Action | Command line observed | Purpose |
|---|---|---|
| Create local account | `net.exe user /add svcvnc Password123!` | New account **`svcvnc`** with a hardcoded password |
| Grant admin | `net.exe localgroup administrators svcvnc /add` | Promote `svcvnc` to local Administrators |
| Disable firewall | `netsh.exe advfirewall set allprofiles state off` | Turn off Windows Firewall for all profiles |
| UAC bypass | `fodhelper.exe` (×4) | Known UAC-bypass binary (ms-settings protocol handler) |
| Internal scan | `C:\windows\temp\hdoor.exe -hbs 192.168.9.1-192.168.9.50 /b /m /n` | Scan of the internal range **192.168.9.1–192.168.9.50** |
| Discovery | `whoami.exe /groups` (×4), `whoami.exe`, `NETSTAT.EXE -an` | Token/group enumeration and connection inventory |
| Data staging | `tar.exe -cvzf archive.tar *` | Archive the working directory into a single file for exfiltration |

## Analyst note

This is a textbook post-compromise checklist executed in order: escalate (fodhelper), persist independently of the implant (a named local admin account, `svcvnc`), blind the host (firewall off), map the network (hdoor scan of the full /24-ish range — which is how the Struts server at 192.168.9.30 in Scenario 03 was likely found), and package data (tar). The hardcoded password `Password123!` and the service-like account name `svcvnc` are high-fidelity hunt artifacts: both strings are rare enough to search verbatim across the fleet, and the account name mimics a VNC service account to blend in.

## Evidence

- `evidence/s4_tradecraft_commands.csv` — full command-line output of the published query (11 rows)
