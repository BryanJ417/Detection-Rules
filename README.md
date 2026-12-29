# SOC Detection Rules Repository

Splunk SPL detection rules for Windows, AWS and Azure / Entra ID, mapped to MITRE ATT&CK.

**Author:** Bryan Jorge | [LinkedIn](https://linkedin.com/in/bryanjorge) | [GitHub](https://github.com/BryanJ417)

There are 23 detection rules: 12 on-premises and 11 cloud. Each file holds the query and, in comments, its ATT&CK mapping, severity, tuning notes, known false positives, response steps and investigation queries.

## Status

In the December 2026 refresh, every rule was reviewed against Splunk, Microsoft, AWS and MITRE documentation, and several were corrected. **The rules were syntax-reviewed, not executed: no Splunk instance was available.** Run each one against your own data before you turn it into an alert.

## Rules

Severity is the value in the rule header. Some on-premises rules also calculate a severity per result.

### Authentication

| Rule | Severity | Detects |
|---|---|---|
| [Brute Force Detection](authentication/brute_force_detection.spl) | High | More than 10 failed logons from one source in 5 minutes (4625) |
| [Account Lockout Spike](authentication/account_lockout_spike.spl) | Medium | Lockouts above the average plus two standard deviations (4740) |
| [Multiple Failed Logins](authentication/multiple_failed_logins.spl) | High | One source failing against 5 or more accounts; labels spraying or guessing (4625) |

### Lateral movement

| Rule | Severity | Detects |
|---|---|---|
| [PsExec Execution](lateral-movement/psexec_execution.spl) | High | PSEXESVC service, psexec process or PSEXESVC pipe (7045, Sysmon 1, 5145) |
| [Admin Share Access](lateral-movement/admin_share_access.spl) | Medium | C$ or ADMIN$ opened on several hosts by one source (5140) |
| [Pass-the-Hash](lateral-movement/pass_the_hash.spl) | High | NTLM network logons with no session key, spread over several hosts (4624) |

### Privilege escalation

| Rule | Severity | Detects |
|---|---|---|
| [Mimikatz Usage](privilege-escalation/mimikatz_usage.spl) | Critical | LSASS access masks, Mimikatz command lines and binary name (Sysmon 1 and 10, 4656) |
| [Unauthorized Admin Account](privilege-escalation/unauthorized_admin_account.spl) | High | New account then added to local Administrators (4720, 4732) |
| [Service Creation PrivEsc](privilege-escalation/service_creation_privesc.spl) | Medium | Suspicious new service that runs as LocalSystem (7045) |

### Persistence

| Rule | Severity | Detects |
|---|---|---|
| [Scheduled Task Creation](persistence/scheduled_task_creation.spl) | Medium | Tasks that run script engines, encoded commands or user-writable paths (4698, Sysmon 1) |
| [Registry Run Key](persistence/registry_run_key.spl) | Medium | Suspicious values written to Run and RunOnce keys (Sysmon 13) |
| [New Service Installation](persistence/new_service_installation.spl) | Medium | Suspicious new service under any account (7045) |

### AWS (CloudTrail)

| Rule | Severity | Detects |
|---|---|---|
| [Access Key from New Geolocation](aws/access_key_new_geolocation.spl) | High | Successful use from a country not seen for that principal in 30 days |
| [Root Account Usage](aws/root_account_usage.spl) | Critical | Any root activity that an AWS service did not perform |
| [IAM Policy Privilege Escalation](aws/iam_policy_privilege_escalation.spl) | Critical | Admin-level policy attached or written, or a principal changing its own permissions |
| [Role Assumption Chaining](aws/role_assumption_chaining.spl) | High | Three or more AssumeRole calls in 10 minutes, or an assumed role crossing accounts |
| [High-Volume S3 GetObject](aws/s3_high_volume_getobject.spl) | High | Bulk object reads by count, volume or number of buckets |
| [S3 Bucket Made Public](aws/s3_bucket_made_public.spl) | Critical | Public ACL or policy, Block Public Access switched off, or bucket policy deleted |
| [EC2 Cryptomining Launch](aws/ec2_cryptomining_instance_launch.spl) | High | GPU or large-instance launches, or many launches across regions |

### Azure and Entra ID

| Rule | Severity | Detects |
|---|---|---|
| [Entra ID Impossible Travel](azure/entra_id_impossible_travel.spl) | High | Two sign-ins more than 500 km apart within 60 minutes |
| [Privileged Role Assignment](azure/privileged_role_assignment.spl) | Critical | High-privilege Entra ID or Azure RBAC role assigned, inside or outside PIM |
| [Blob Storage Anomalous Download](azure/blob_storage_anomalous_download.spl) | High | Bulk blob reads, AzCopy or command-line transfers, anonymous access |
| [VM Extension RCE Backdoor](azure/vm_extension_rce_backdoor.spl) | Critical | Script-running or credential-reset VM extensions installed |

## ATT&CK coverage

Techniques were checked against ATT&CK Enterprise v20.2. A technique listed here means that a rule looks for some of its behavior, not that the technique is fully covered.

| ID | Technique | Tactics | Rules |
|---|---|---|---|
| T1003.001 | OS Credential Dumping: LSASS Memory | Credential access | `mimikatz_usage.spl` |
| T1021.002 | Remote Services: SMB/Windows Admin Shares | Lateral movement | `psexec_execution.spl`, `admin_share_access.spl` |
| T1053.005 | Scheduled Task/Job: Scheduled Task | Execution, Persistence, Privilege escalation | `scheduled_task_creation.spl` |
| T1078.004 | Valid Accounts: Cloud Accounts | Stealth, Persistence, Privilege escalation, Initial access | `access_key_new_geolocation.spl`, `root_account_usage.spl`, `iam_policy_privilege_escalation.spl`, `role_assumption_chaining.spl`, `entra_id_impossible_travel.spl` |
| T1098.003 | Account Manipulation: Additional Cloud Roles | Persistence, Privilege escalation | `iam_policy_privilege_escalation.spl`, `privileged_role_assignment.spl` |
| T1110 | Brute Force | Credential access | `brute_force_detection.spl` |
| T1110.001 | Brute Force: Password Guessing | Credential access | `account_lockout_spike.spl`, `multiple_failed_logins.spl` |
| T1110.003 | Brute Force: Password Spraying | Credential access | `multiple_failed_logins.spl` |
| T1136.001 | Create Account: Local Account | Persistence | `unauthorized_admin_account.spl` |
| T1496.001 | Resource Hijacking: Compute Hijacking | Impact | `ec2_cryptomining_instance_launch.spl` |
| T1530 | Data from Cloud Storage | Collection | `s3_high_volume_getobject.spl`, `s3_bucket_made_public.spl`, `blob_storage_anomalous_download.spl` |
| T1543.003 | Create or Modify System Process: Windows Service | Persistence, Privilege escalation | `service_creation_privesc.spl`, `new_service_installation.spl` |
| T1547.001 | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | Persistence, Privilege escalation | `registry_run_key.spl` |
| T1548.005 | Abuse Elevation Control Mechanism: Temporary Elevated Cloud Access | Privilege escalation | `role_assumption_chaining.spl` |
| T1550.002 | Use Alternate Authentication Material: Pass the Hash | Lateral movement | `pass_the_hash.spl` |
| T1569.002 | System Services: Service Execution | Execution | `psexec_execution.spl` |
| T1651 | Cloud Administration Command | Execution | `vm_extension_rce_backdoor.spl` |

## Using a rule

1. Open the `.spl` file and paste all of it into the Splunk search bar. The notes are SPL comments (triple backticks), which need Splunk 8.1 or later.
2. Change the index and sourcetype names to match your environment.
3. Run it over 7 to 14 days of history and look at what it returns.
4. Set thresholds and exclusions from the tuning notes in the file.
5. Save it as a scheduled alert. Match the search window to the rule: `account_lockout_spike.spl` and `access_key_new_geolocation.spl` need a long baseline, and their notes explain how to schedule them.

## Log sources

| Platform | Needed | Index and source in the rules |
|---|---|---|
| Windows | Security and System event logs in classic (non-XML) format, with the Splunk Add-on for Microsoft Windows | `index=windows`, `source="WinEventLog:Security"` or `"WinEventLog:System"` |
| Sysmon | Events 1, 10 and 13, with the Splunk Add-on for Sysmon | `index=sysmon` |
| AWS | CloudTrail in all regions, plus S3 data events for `s3_high_volume_getobject.spl`, with the Splunk Add-on for AWS | `index=aws_cloudtrail`, `aws:cloudtrail` |
| Entra ID | Sign-in and audit logs through Event Hub, with the Splunk Add-on for Microsoft Cloud Services | `index=azure_aad`, `azure:monitor:aad` |
| Azure | Activity log through Event Hub | `index=azure_activity`, `azure:monitor:activity` |
| Azure Storage | StorageRead resource logs, enabled on each storage account | `index=azure_storage`, `azure:storage:blob` (placeholder name) |

## Risk scores

The cloud rules and `pass_the_hash.spl` output a `risk_score` from 0 to 100. Overlapping thresholds sit in one `case()`, highest first, so only the top one counts. Separate factors, such as single-factor sign-in, are then added. The weights are judgment calls for ranking results, not measured probabilities.

## Limitations

- Field names depend on the add-on and its version. Windows logs collected as XML use different names (`TargetUserName`, `IpAddress`) and need the queries adapted.
- `service_creation_privesc.spl` is `new_service_installation.spl` limited to LocalSystem services, so both fire on the same event.
- `pass_the_hash.spl` relies on a weak signal. Legitimate NTLM applications also log `Key_Length=0`.
- `impossible_travel` and `new_geolocation` results depend on IP geolocation, and VPNs trigger them.
- Azure RBAC and VM extension rules need the Start and Success events of an operation in the same search window.

## Checks

`tests/validate_rules.py` uses only the Python standard library and runs in GitHub Actions. It checks required metadata, ATT&CK IDs and names, comment syntax, balanced quotes and brackets, quoting of dotted field names, that regexes compile, and that this README matches the files. It does not run SPL.

```
python tests/validate_rules.py
```

## Adding a rule

Start from [`templates/detection_rule_template.md`](templates/detection_rule_template.md), add the rule to the tables above, and run the validator.

## Changelog

**Version 2.1 (December 2026)**
- Corrected comment syntax, field quoting, field names, regex escaping and scoring across the rules
- Corrected ATT&CK mappings and out-of-date response commands
- Added a rule validator and CI

**Version 2.0 (February 2026)**
- Added 11 cloud detection rules (7 AWS + 4 Azure)

**Version 1.0 (January 2026)**
- Initial release with 12 on-premises detection rules

## License

MIT License — Free to use and modify for security operations

## Contact

For questions or collaboration: **bryanjorge417@gmail.com**
