# Scenario 02 — Fileless PowerShell: registry-staged payload and scheduled-task persistence

**Storyline:** Frothly (FYODOR-L) · **Data:** Sysmon Event ID 1 (process creation) · **ATT&CK:** T1059.001 (PowerShell), T1547.001 (Registry Run Keys — registry-resident payload), T1053.005 (Scheduled Task), T1027 (Obfuscated Files or Information)

## Question

On the compromised workstation FYODOR-L, how is the PowerShell implant launched and persisted without a payload file on disk? Find the encoded/in-memory execution command lines and any scheduled task created to relaunch it.

## SPL

```spl
index=botsv3 earliest=0 sourcetype="xmlwineventlog:microsoft-windows-sysmon/operational" "<EventID>1</EventID>" ("-enc" OR "FromBase64String" OR "IEX")
| rex field=_raw "Name='CommandLine'>(?<command_line>[^<]+)<"
| rex field=_raw "Name='User'>(?<user>[^<]+)<"
| stats count BY host, user, command_line
| sort - count
```

```spl
index=botsv3 earliest=0 sourcetype="xmlwineventlog:microsoft-windows-sysmon/operational" "<EventID>1</EventID>" schtasks.exe
| rex field=_raw "Name='CommandLine'>(?<command_line>[^<]+)<"
| rex field=_raw "Name='User'>(?<user>[^<]+)<"
| table _time, host, user, command_line
| sort _time
```

## Findings

**Registry-staged, two-stage launch (FYODOR-L).** The implant bootstraps itself from a registry value — nothing executable needs to exist as a file:

```
"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -NoP -NonI -W Hidden -c $x=$((gp HKCU:Software\Microsoft\Windows Update).Update); powershell -NoP -NonI -W Hidden -enc $x
```

The first (hidden, non-interactive) PowerShell reads the `Update` value under `HKCU\Software\Microsoft\Windows Update` and hands it to a second PowerShell as an encoded command (`-enc`).

**Scheduled-task persistence.** At **2018-08-20 10:09:44 UTC**, user `AzureAD\FyodorMalteskesko` on FYODOR-L created a task:

```
schtasks.exe /Create /F /RU system /SC DAILY /ST 18:45 /TN Updater /TR "powershell.exe -NonI -W hidden -c \"IEX ([Text.Encoding]::UNICODE.GetString([Convert]::FromBase64String((gp HKLM:\Software\Microsoft\Network debug).debug)))\""
```

- Task name: **Updater** — runs **daily at 18:45 as SYSTEM**.
- The task decodes a second registry-resident payload: the `debug` value under `HKLM\Software\Microsoft\Network debug`, Base64 → Unicode string → `IEX` (in-memory execution).
- The same task was deleted at **10:16:54 UTC** (`schtasks.exe /Delete /TN Updater /F`) — created and removed within ~7 minutes, consistent with an operator testing persistence and then cleaning up, while the beaconing (Scenario 01) continued until 11:59 UTC.

## Analyst note

Two different registry keys (`HKCU\...\Windows Update` and `HKLM\...\Network debug`) store two different encoded payloads — a user-context launcher and a SYSTEM-context scheduled task. Hunting lesson: for fileless PowerShell, the command line *is* the evidence; Sysmon Event ID 1 with full command-line logging turns a "no file to hash" problem into a fully reconstructable launch chain. Both registry value names are deliberately bland ("Update", "debug", "Network debug") to blend with legitimate software keys.

## Evidence

- `evidence/s2q1_encoded_powershell.csv` — all encoded/IEX-style PowerShell command lines by host and user (38 rows)
- `evidence/s2q2_scheduled_tasks.csv` — the `Updater` task creation and deletion events
