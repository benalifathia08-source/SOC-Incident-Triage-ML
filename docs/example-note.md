# INC-07: Owner-level role granted on the whole subscription

**Verdict:** Not decided. The analyst decides.

## Facts (from the logs, written by code)

| | |
|---|---|
| Severity | High |
| Time (UTC) | 2026-12-22 11:32:25 |
| Caller | admin@lab.example (203.0.113.10) |
| Role | Owner |
| Scope | whole subscription |
| Given to | another user |
| Other alerts, same caller, within 15 minutes | Command run on a VM through Azure; High-risk permission granted to an app; Identity gave itself access to a Key Vault; Many Key Vault secrets read in a short time; New credential added to an app; SSH or RDP opened to the internet; Security logging turned off; Storage account protection weakened; User added to a privileged Entra role |
| ATT&CK (from the rule) | T1098.003 |

**Why it matters:** An owner controls everything in this scope and can give access to others.

## Change request R01: matches the request

> admin@lab.example will give the Owner role on the subscription to the new platform lead. Planned for 22 December 2026, 11:00 to 12:00 UTC.

| Compared | In the log | In the request | Fits? |
|---|---|---|---|
| approved in the ticket system |  | approved | yes |
| written before the change | 2026-12-22 11:32 UTC | 2026-12-21 09:00 UTC | yes |
| done by | admin@lab.example | admin@lab.example | yes |
| kind of change | give a role to an account, or a permission to an app | asked for | yes |
| target | subscription | subscription | yes |
| detail | Owner | Owner | yes |
| time | 2026-12-22 11:32 UTC | 2026-12-22 11:00 to 2026-12-22 12:00 | yes |

A match does not close the incident: requests can be forged, and accounts can be stolen. Confirm with the person by phone or chat.

## Response steps (from the detection rule)

1. Confirm with the person in 'Caller', by phone or chat, that this was planned.
2. Not planned: remove the role and block both accounts.
3. Check in AzureActivity what the new owner did since the grant.
4. Look for other alerts from the same caller in the last 24 hours.

