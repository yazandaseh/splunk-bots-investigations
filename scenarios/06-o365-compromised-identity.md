# Scenario 06 — Office 365: the compromised identity grants mailbox access, plants a transport rule, and exports a mailbox search

**Storyline:** Frothly Office 365 · **Data:** `ms:o365:management` audit log · **ATT&CK:** T1137 / T1114.003 (Email Collection / forwarding & mailbox rules), T1078.004 (Valid Accounts: Cloud Accounts), T1048 (Exfiltration)

## Question

Fyodor Malteskesko's workstation is compromised (Scenarios 01–04). Was his cloud identity abused too? Look for sensitive Exchange/SharePoint administrative operations — mailbox permission grants, transport rules, and mailbox searches/exports — and attribute them.

## SPL

```spl
index=botsv3 earliest=0 sourcetype="ms:o365:management" Operation IN ("Add-MailboxPermission", "Add-RecipientPermission", "New-TransportRule", "New-MailboxSearch", "Start-MailboxSearch", "Set-Mailbox")
| table _time, UserId, Operation, ClientIP
| sort _time
```

```spl
index=botsv3 earliest=0 sourcetype="ms:o365:management" UserId="fyodor@froth.ly"
| stats count BY Operation
| sort - count
```

## Findings

Filtering the O365 audit log to high-impact operations returns just **8 events — and 7 of them belong to `fyodor@froth.ly`**:

| time (UTC, 2018-08-20) | user | operation | client IP |
|---|---|---|---|
| 10:48:28 | fyodor@froth.ly | **New-MailboxSearch** | 104.207.83.63 |
| 10:48:32 | fyodor@froth.ly | **Start-MailboxSearch** | 104.207.83.63 |
| 11:09:59 | fyodor@froth.ly | **Add-RecipientPermission** | 104.207.83.63 |
| 11:10:00 | fyodor@froth.ly | **Add-MailboxPermission** | 104.207.83.63 |
| 11:21:40 | fyodor@froth.ly | **New-TransportRule** | 199.66.91.253 |
| 11:43:02 | fyodor@froth.ly | Set-Mailbox | (IPv6, Microsoft range) |
| 11:44:29 | DevilFish-ApplicationAccount | Set-Mailbox | 132.245.13.52 (service account — expected noise) |
| 14:47:15 | fyodor@froth.ly | Set-Mailbox | (IPv6, Microsoft range) |

**Activity profile.** Across the whole dataset, `fyodor@froth.ly` generated only ~57 audit events, but they are disproportionately sensitive: 19 `UserLoggedIn`, a cluster of eDiscovery behaviour (`SearchQueryPerformed`, `SearchCreated`, `SearchStarted`, `SearchExported`, `ViewedSearchExported` ×4) alongside the permission grants and transport rule above. Compare the tenant's busiest identity, the `app@sharepoint` service account with 862 `FileAccessed` events — bulk file access is service noise; Fyodor's low-volume, admin-flavoured trail is the anomaly.

**Timing ties the storylines together.** The mailbox-permission grants (11:09–11:10 UTC) and the transport rule (11:21 UTC) were created **while the PowerShell implant on FYODOR-L was still beaconing** to 45.77.53.176 (10:01–11:59 UTC, Scenario 01) — and from external client IPs (104.207.83.63, 199.66.91.253) rather than the workstation's session.

## Analyst note

This is the standard business-email-compromise playbook executed with a stolen identity: run a compliance search across mailboxes and export the results (10:48), grant yourself (or an accomplice) mailbox permissions (11:09–11:10), then plant a transport rule to siphon or hide mail going forward (11:21) — each action individually "administrative," devastating in sequence. The investigative move that surfaces it is subtracting the noise first: restricting the audit log to a short list of rare, high-impact operations collapses 1,073 O365 events to 8 rows, 7 of which are the incident.

## Evidence

- `evidence/s6q1_sensitive_operations.csv` — all sensitive-operation events in the dataset (8 rows)
- `evidence/s6q2_fyodor_activity_profile.csv` — fyodor@froth.ly's full operation profile (22 rows)
