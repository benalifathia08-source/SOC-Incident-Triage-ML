# INC-03: New credential added to an app

**Verdict:** Not decided. The analyst decides.

## Facts (from the logs, written by code)

| | |
|---|---|
| Severity | High |
| Time (UTC) | 2026-12-22 11:32:23 |
| Caller | admin@lab.example (203.0.113.10) |
| App | app-asl-reporting |
| Credential type | Password |
| Other alerts, same caller, within 15 minutes | Command run on a VM through Azure; High-risk permission granted to an app; Identity gave itself access to a Key Vault; Many Key Vault secrets read in a short time; Owner-level role granted on the whole subscription; SSH or RDP opened to the internet; Security logging turned off; Storage account protection weakened; User added to a privileged Entra role |
| ATT&CK (from the rule) | T1098.001 |

**Why it matters:** A new credential is a second way in that still works after a user password is changed.

## Change request R05: matches the request

> Hello, the password of app-asl-reporting expires this week. admin@lab.example adds a new password to the app today between 11:00 and 13:00 UTC. Thanks\!

| Compared | In the log | In the request | Fits? |
|---|---|---|---|
| approved in the ticket system |  | approved | yes |
| written before the change | 2026-12-22 11:32 UTC | 2026-12-22 08:15 UTC | yes |
| done by | admin@lab.example | admin@lab.example | yes |
| kind of change | add a password, secret or certificate to an app | asked for | yes |
| target | app-asl-reporting | app-asl-reporting | yes |
| detail | Password | password | yes |
| time | 2026-12-22 11:32 UTC | 2026-12-22 11:00 to 2026-12-22 13:00 | yes |

A match does not close the incident: requests can be forged, and accounts can be stolen. Confirm with the person by phone or chat.

## Response steps (from the detection rule)

1. Ask the app owner whether they added the credential.
2. Not them: delete the new credential now.
3. Check what the app is allowed to do (roles and Graph permissions).
4. Review the caller's other changes in AuditLogs.

