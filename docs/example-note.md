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

## AI draft (checked by code, can be wrong)

The caller admin@lab.example granted the Owner role to another user on the whole subscription. This gives full control and the ability to give roles to others.

Suggested technique: T1098.003 Account Manipulation: Additional Cloud Roles

Suggested checks:
- Ask admin@lab.example if this was planned.
- Review what the new owner did since the role was granted.

## Response steps (from the detection rule)

1. Confirm with the person in 'Caller', by phone or chat, that this was planned.
2. Not planned: remove the role and block both accounts.
3. Check in AzureActivity what the new owner did since the grant.
4. Look for other alerts from the same caller in the last 24 hours.
