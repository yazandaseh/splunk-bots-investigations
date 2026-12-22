# Scenario 05 — AWS: GuardDuty port probe on the Frothly web tier, and the security-group change that exposed it

**Storyline:** Frothly AWS (us-west-1) · **Data:** GuardDuty (`aws:cloudwatch:guardduty`), VPC Flow Logs (`aws:cloudwatchlogs:vpcflow`), CloudTrail (`aws:cloudtrail`) · **ATT&CK:** T1046 (Network Service Discovery), T1133 (External Remote Services), T1078.004 (Valid Accounts: Cloud Accounts)

## Question

GuardDuty raised a finding against a Frothly web server in AWS. What was probed, by whom, and did the traffic get through? Separately: who changed that instance's security group to expose a service to the entire internet, and was MFA involved?

## SPL

```spl
index=botsv3 earliest=0 sourcetype="aws:cloudwatch:guardduty"
| eval finding_type=spath(_raw, "detail.type"), severity=spath(_raw, "detail.severity"), instance_id=spath(_raw, "detail.resource.instanceDetails.instanceId"), public_ip=spath(_raw, "detail.resource.instanceDetails.networkInterfaces{0}.publicIp"), prober_ip=spath(_raw, "detail.service.action.portProbeAction.portProbeDetails{0}.remoteIpDetails.ipAddressV4"), probed_port=spath(_raw, "detail.service.action.portProbeAction.portProbeDetails{0}.localPortDetails.port"), blocked=spath(_raw, "detail.service.action.portProbeAction.blocked")
| table _time, finding_type, severity, instance_id, public_ip, prober_ip, probed_port, blocked
```

```spl
index=botsv3 earliest=0 sourcetype="aws:cloudwatchlogs:vpcflow" "122.112.243.11"
| rex field=_raw "^(?<version>\S+) (?<account_id>\S+) (?<interface_id>\S+) (?<srcaddr>\S+) (?<dstaddr>\S+) (?<srcport>\S+) (?<dstport>\S+) (?<protocol>\S+) (?<packets>\S+) (?<bytes>\S+) (?<start>\S+) (?<end>\S+) (?<action>\S+) (?<log_status>\S+)"
| table _time, srcaddr, dstaddr, srcport, dstport, protocol, packets, bytes, action
```

```spl
index=botsv3 earliest=0 sourcetype="aws:cloudtrail"
| eval event_name=spath(_raw, "eventName")
| search event_name="AuthorizeSecurityGroupIngress"
| eval user=spath(_raw, "userIdentity.userName"), src_ip=spath(_raw, "sourceIPAddress"), group_id=spath(_raw, "requestParameters.groupId"), cidr=spath(_raw, "requestParameters.ipPermissions.items{0}.ipRanges.items{0}.cidrIp"), from_port=spath(_raw, "requestParameters.ipPermissions.items{0}.fromPort"), protocol=spath(_raw, "requestParameters.ipPermissions.items{0}.ipProtocol"), mfa=spath(_raw, "userIdentity.sessionContext.attributes.mfaAuthenticated")
| table _time, user, src_ip, group_id, protocol, from_port, cidr, mfa
```

```spl
index=botsv3 earliest=0 sourcetype="aws:cloudtrail"
| eval event_name=spath(_raw, "eventName")
| search event_name="ConsoleLogin"
| eval user=spath(_raw, "userIdentity.userName"), src_ip=spath(_raw, "sourceIPAddress"), error=spath(_raw, "errorMessage")
| table _time, user, src_ip, error
| sort _time
```

> The AWS add-on was not installed, so CloudTrail/GuardDuty JSON fields are extracted with `spath` inside `eval`.

## Findings

**The probe (2018-08-20 14:04:02 UTC).** GuardDuty finding **`Recon:EC2/PortProbeUnprotectedPort`** (severity 2) against instance **`i-0cc93bade2b3cba63`** (public IP **54.183.247.244**, private 172.16.0.145, part of the Frothly "WebServers" autoscaling group): its **SSH port 22** was probed by **122.112.243.11** (geolocated by GuardDuty to Beijing, China Telecom), and the finding explicitly records **`blocked = false`**.

**The traffic got through.** VPC flow logs for the instance's ENI show an accepted SSH exchange with the prober at 13:51 UTC: 122.112.243.11 → 172.16.0.145:22 (6 packets, 360 bytes) and a reply 172.16.0.145:22 → 122.112.243.11 (2 packets, 100 bytes), action **ACCEPT** in both directions — i.e., the probe reached a listening SSH service and received responses before GuardDuty fired.

**The exposure (2018-08-20 15:07:32 UTC).** The only `AuthorizeSecurityGroupIngress` call in the dataset was made by IAM user **`bstoll`** from **107.77.212.175**, against security group **`sg-0849cdeb5ef571996`** — the same group attached to the probed instance — opening **UDP port 11211 (memcached) to `0.0.0.0/0`** (and `::/0` in the paired IPv6 rule). The session's CloudTrail record shows **`mfaAuthenticated = false`**.

**Console access.** All four `ConsoleLogin` events in the dataset belong to `bstoll`, all successful (no error message): 09:35:27 UTC from 157.97.121.132, then 13:57:22, 14:06:36 and 15:04:44 UTC from 107.77.212.175 — the last one three minutes before the security-group change, from the same IP that made it.

## Analyst note

Two different risk stories share one instance. Externally, an unprotected SSH port was probed from overseas and the flow logs prove the service answered. Internally, a non-MFA console session opened memcached (UDP 11211) to the whole internet on the web tier's security group — the exact misconfiguration behind memcached reflection/amplification abuse. Whether `bstoll` was careless or compromised can't be settled from these logs alone, but the timeline (login 15:04 → exposure 15:07, no MFA) is exactly what an investigator would hand to the cloud team: revoke the rule, force MFA, and review every action in that session.

## Evidence

- `evidence/s5q1_guardduty_finding.csv` — the GuardDuty finding, extracted
- `evidence/s5q2_vpcflow_probe.csv` — accepted SSH flow records for the prober IP
- `evidence/s5q3_security_group_change.csv` — the `AuthorizeSecurityGroupIngress` call
- `evidence/s5q4_console_logins.csv` — all console logins in the dataset (4 rows)
