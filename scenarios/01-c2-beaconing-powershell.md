# Scenario 01 — Find the C2: PowerShell beaconing to a single external IP

**Storyline:** Frothly (on-prem endpoints) · **Data:** Sysmon (`xmlwineventlog:microsoft-windows-sysmon/operational`), Event ID 3 (network connection) · **ATT&CK:** T1071.001 (Application Layer Protocol: Web Protocols), T1059.001 (PowerShell)

## Question

A Frothly workstation is suspected of beaconing to an attacker-controlled server. Using Sysmon network-connection telemetry, identify the destination IP with anomalous connection volume, the hosts, users and process responsible, and the first/last seen window.

## SPL

```spl
index=botsv3 earliest=0 sourcetype="xmlwineventlog:microsoft-windows-sysmon/operational" "<EventID>3</EventID>"
| rex field=_raw "Name='DestinationIp'>(?<dest_ip>[^<]+)<"
| stats count BY dest_ip
| sort - count
```

```spl
index=botsv3 earliest=0 sourcetype="xmlwineventlog:microsoft-windows-sysmon/operational" "<EventID>3</EventID>" "45.77.53.176"
| rex field=_raw "Name='Image'>(?<image>[^<]+)<"
| rex field=_raw "Name='User'>(?<user>[^<]+)<"
| rex field=_raw "Name='DestinationPort'>(?<dest_port>[^<]+)<"
| stats count BY host, user, image, dest_port
| sort - count
```

```spl
index=botsv3 earliest=0 sourcetype="xmlwineventlog:microsoft-windows-sysmon/operational" "<EventID>3</EventID>" "45.77.53.176"
| stats count, min(_time) AS first_seen, max(_time) AS last_seen
| convert ctime(first_seen) ctime(last_seen)
```

> The Windows add-on was not installed in this environment, so Sysmon XML fields (`DestinationIp`, `Image`, `User`, `DestinationPort`) are extracted at search time with `rex`.

## Findings

One destination IP dominates all Sysmon network connections in the dataset:

| dest_ip | connections |
|---|---|
| **45.77.53.176** | **4,920** |
| 192.168.9.30 (internal) | 61 |
| 52.166.12.243 | 24 |
| 52.160.42.250 | 9 |
| (27 further IPs) | ≤ 5 each |

The 4,920 connections to **45.77.53.176** break down as:

| host | user | process | port | count |
|---|---|---|---|---|
| FYODOR-L | NT AUTHORITY\SYSTEM | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` | 443 | 2,011 |
| FYODOR-L | AzureAD\FyodorMalteskesko | `powershell.exe` | 443 | 1,838 |
| ABUNGST-L | AzureAD\AlBungstein | `powershell.exe` | 443 | 1,070 |
| FYODOR-L | AzureAD\FyodorMalteskesko | `powershell.exe` | 3333 | 1 |

- **Window:** first seen **2018-08-20 10:01:04 UTC**, last seen **2018-08-20 11:59:36 UTC** — ~2 hours of sustained beaconing.
- The connecting process in **every** case is `powershell.exe` — no browser or legitimate application traffic.
- Two hosts are implicated: **FYODOR-L** (3,850 connections, running both as the logged-on user and as SYSTEM) and **ABUNGST-L** (1,070 connections).

## Analyst note

Volume alone separates this IP from the background: the next external destination has 24 connections, a ~200× drop. PowerShell making thousands of TLS connections to one bare IP — including in the SYSTEM context on FYODOR-L — is consistent with a script-based implant beaconing, not user activity. FYODOR-L is the priority host for triage; Scenarios 02–04 reconstruct what the implant did there, and Scenario 06 shows the same user's identity being abused in Office 365.

## Evidence

- `evidence/s1q1_dest_ip_counts.csv` — connections by destination IP (31 rows)
- `evidence/s1q2_c2_breakdown.csv` — host/user/process/port breakdown for 45.77.53.176
- `evidence/s1q3_c2_window.csv` — count, first seen, last seen
