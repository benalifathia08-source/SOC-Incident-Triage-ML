# INC-33: Security logging turned off or reduced

**Verdict:** Not decided. The analyst decides.

## Facts (from the logs, written by code)

| | |
|---|---|
| Severity | High |
| Time (UTC) | 2026-12-22 15:31:38 |
| Caller | admin@lab.example (203.0.113.10) |
| Changed item | log export |
| Item name | blob-access-to-law |
| Change | edited, no longer records: StorageDelete |
| Other alerts, same caller, within 15 minutes | Command run on a VM through Azure; Identity gave itself access to a Key Vault; Owner-level role granted on the subscription or a resource group; SSH or RDP opened to the internet; Storage account protection weakened |
| ATT&CK (from the rule) | T1562.008 |

## AI draft (checked by code, can be wrong)

The caller admin@lab.example edited the log export blob-access-to-law to stop recording StorageDelete events. This change reduces visibility into storage deletions, which could allow attackers to hide activity.

Suggested technique: T1562.008 Impair Defenses: Disable or Modify Cloud Logs

Suggested checks:
- Turn the log export back on to restore visibility.
- Verify that logs are now correctly recorded in the table.
- Ask admin@lab.example if this change was intentional for maintenance.

## Response steps (from the detection rule)

1. Turn the log export back on first: you are blind until then.
2. Check that new records really arrive in the table.
3. Ask the caller whether this was planned maintenance.
4. Review what the caller did just before and after. For storage, also check the metrics and soft-deleted files: they do not depend on the log.

