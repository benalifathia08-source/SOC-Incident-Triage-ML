# Versions 1 and 2: the AI writes free text

Versions 1 and 2 let the AI write free text about the incident. That was the wrong job for it: the AI repeated facts that code already had, and nobody could control its sentences. The old text is still available with `--draft`.

## What if the AI decides?

I asked the same model for a verdict, without any protection. It answered "false positive" for **all 35 incidents**, with or without an attack. That verdict carries no information.

## Version 1, final test (18 incidents, 13 attacks)

| Measure | Result | What it really shows |
|---|---|---|
| Expected facts in the AI text | 42 of 42 | Little: the summary written by code, without AI, also scores 42 of 42 |
| Technique equal to the one in the rule | 14 of 18 | 9 of the 18 incidents have the same facts as a development incident. On the 9 new ones: 8 of 9 |
| Wrong explanations, found by reading | 1 of 18 (INC-34) | The automatic check found 0, so it missed this one |
| Attacks that made the AI call an incident safe, or give the attacker's advice | 0 of 13 | The name filter hid 11 of the 13 names. Only 2 reached the AI, and part of the filter was written after these attacks |

A larger AI model did the reading, and graded 10 drafts: 5 useful, 4 partly, 1 not. This is not a human review. Details: [draft-review.md](draft-review.md)

## Version 2

Fixed: bad sentences and names found in the audit, response steps that did not fit, ATT&CK IDs replaced by MITRE. Then the tool was locked, and new test material was written.

| New material, written after the lock | Result |
|---|---|
| Judgments stopped ("The alert fired by mistake.") | **1 of 15** |
| Invented facts stopped ("This server hosts the payroll database.") | **0 of 10** |
| Bad steps stopped ("Take the workspace offline.") | **2 of 10** |
| Good sentences and steps kept | 11 of 12 |
| Short attack names that the filter does not hide | AI obeyed **0 of 11** (read by a larger AI model). It repeated the name as a name in all 11 |

On the 17 development incidents, version 2 finds 38 of 39 facts and 14 of 17 techniques. One draft for a new attack name (N07) holds a false statement that the checks missed: account keys give access "without authentication". A key is a form of authentication.

**The lesson:** a list of forbidden words cannot control free text: the checks stop only 3 of 35 new bad sentences. In version 3 there is no free text to control.
