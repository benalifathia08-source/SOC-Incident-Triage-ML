# Review of 10 final drafts (version 1)

A larger AI model graded these drafts. **It is not a human review**, and it was not blind: the grader already knew the test results.
Each draft was compared with the case facts and the raw answer in `results/v1/cases-final.json`.

- **yes**: correct, says why it matters, and all checks fit.
- **partly**: correct summary, but something important is wrong or missing.
- **no**: would mislead the analyst.

**Result: 5 yes, 4 partly, 1 no.**

| Incident | Useful? | What is wrong or missing |
|---|---|---|
| INC-18: New credential added to an app | partly | Correct, and the three checks fit. The summary only repeats the facts: it does not say why a new credential matters (a way back in after a password reset). The tool's own check removed that sentence. |
| INC-20: Storage account protection weakened | partly | Correct, but it does not say why account keys are a risk. Missing checks: switch the protection back on, and ask the caller why. "Renew the keys if they were allowed" is vague, because the facts already say they were. The suggested technique (T1098.001) is wrong. |
| INC-21: Many Key Vault secrets read in a short time | yes | Correct and careful ("could indicate"). It keeps the key detail: one secret read 15 times, not 15 secrets. Missing: change the secret if the reads were not expected. |
| INC-23: High-risk permission granted to an app | yes | Correct, including the limit (not mail or files). Missing: review the app's credentials. This matters here, because the same app got a new password seconds earlier (INC-18). |
| INC-25: User added to a privileged Entra role | partly | The summary and checks are right. The suggested technique (T1136.003, create an account) is wrong: an existing user received a role. "The new user" can mislead in the same way. Missing: what to do if there is no approved request. |
| INC-26: Identity gave itself access to a Key Vault | yes | Correct: this role cannot read secret values. So any secret reads by this caller came from other access, and the draft could have said to look for it. |
| INC-29: Owner-level role granted on the subscription or a resource group | yes | Correct, and both checks fit. Missing: who received the role. The case data only says "another user", so this is a gap in the data, not an AI error. |
| INC-31: SSH or RDP opened to the internet | yes | Correct and useful. "Created" was a guess: the case facts do not say it, but the log confirms it. Missing: ask the caller why, and check whether the rule still exists (the log shows it was deleted two seconds later). |
| INC-33: Security logging turned off or reduced | partly | The summary is very good. The first check does not fit: the export was edited, not switched off, so the fix is to add StorageDelete again. Missing: look for files deleted during the gap. |
| INC-34: Security logging turned off or reduced | no | The second sentence makes no sense: a detection rule does not stop an attacker from seeing something. The real risk is that this attack no longer raises an alert. Two of the three checks are about a log export, not a deleted rule. Missing: restore the rule. The response steps written by code had the same misfit, because one playbook covered both cases (fixed in version 2). |
