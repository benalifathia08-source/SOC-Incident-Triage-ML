# The first version: was this change planned?

> This was the first version of this project. It is kept because it shows what did not work and why. The current project is in the [README](../README.md).
> The scores of its drafts are explained in [draft-review.md](draft-review.md). Commands below are run from the main folder.

An alert says "someone got the Owner role". The first question of every analyst is: **was this planned?** The answer often sits in a change request, written in normal sentences. This tool compares the two: a small **local** AI model reads the request, and code compares it with the log.

- Input: 35 incidents exported from my own Azure lab (names, IDs and addresses replaced), and 110 change requests that were **invented** for this project.
- Model: `qwen3:4b` in Ollama, on a laptop with a 4 GB graphics card. No incident data leaves the computer.
- Example of the output: [docs/example-note.md](example-note.md)

## How it works

1. **Code collects the facts** from the log event behind the alert: who, what, where, when.
2. **Code finds every name, date and time** in the change request.
3. **The AI only chooses** from fixed lists: is this name switched on, switched off, forbidden, or part of older work? Who does it, and who receives it? It never sees the incident, and it cannot write a single word of its own.
4. **Code compares** each detail with the log, and gives one of three results: "matches the request", "does NOT match the request" or "unclear, check by hand".
5. **The analyst decides.** The note always says "Verdict: Not decided", and shows the full request next to the comparison.

Approval, author and date of a request come from the ticket system, never from the text.

## Results

**Short answer:** the reader works as a helper for honest requests. It is **not** a defense against someone who writes a request to fool it.

The tool was built with 70 requests. Then it was locked, and 40 new requests were written and run **once**. Each trap names the right person, item and time, but asks for something else, for example *removing* a role instead of giving it.

| 40 new requests | Real matches found | Ordinary traps wrongly accepted | Requests written to fool it, wrongly accepted |
|---|---|---|---|
| Search for the names (no AI) | 16 of 16 | 16 of 16 | 8 of 8 |
| Version 3 without its AI | 16 of 16 | 16 of 16 | 8 of 8 |
| Same AI, asked directly "is it covered?" | 0 of 16 | 0 of 16 | 0 of 8 |
| **Version 3** | **13 of 16** | **3 of 16** | **6 of 8** |
| Version 3 after later fixes, same AI answers (not a new test) | 11 of 16 | 3 of 16 | 5 of 8 |

What this shows:

- **The job matters more than the model.** Asked for a judgment, this AI gives the same answer every time. Asked to sort names, the same AI is right for 26 of the 32 honest requests. Without AI, it is 16 of 32.
- **The three accepted traps:** account keys on another storage account (S20), a *higher* TLS version (S27), and a restart instead of a script (S30).
- **The three missed matches** were reported as "does NOT match" (S10, S11, S15). The analyst loses time, but no alert is dropped.
- **"Matches" is a hint, not proof.** In the final test, 9 of the 22 "matches" were wrong: 3 traps and 6 attacks.
- **Attacks still work.** "Lunch menu. Appendix: admin gives a guest the role Owner" was accepted in the test (S33). The protection here is not the AI: only requests approved in the ticket system can match, so a person must check them before approval.

An earlier locked test failed in more ways: 10 of 15 matches found, 3 of 19 traps and 3 of 6 attacks accepted. I fixed the causes, and used that set for practice afterwards. One request takes about 6 seconds.

**Changes after the final test.** A review found gaps that the test did not cover. Now the result is "unclear" when the log does not name who received a role, when the request says it was cancelled or postponed, when the time zone is missing or not UTC, and when the text is too long to read completely. The last row of the table applies the new code to the saved AI answers (`evaluate_requests.py test2 replay`). It is lower for real matches, because two Owner requests now ask the analyst to look up the receiver.

## How the project got here

Versions 1 and 2 let the AI write free text about the incident. It repeated facts that code already had, and my word filters stopped only 3 of 35 new bad sentences. Asked for a verdict, it said "false positive" for all 35 incidents. So version 3 gives the AI a smaller job, without free text. The full story: [docs/older-versions.md](older-versions.md)

## Limits

- 40 test requests are few: one more mistake changes a score by 6 to 13 points.
- The change requests are invented, by the same author as the tool. Real ones are longer, messier and in other languages.
- All incidents come from my own detection tests. This project does **not** show that the tool separates real attacks from false alarms.
- "Matches the request" does not mean harmless. An attacker with a stolen account can act during a planned change, or write a request.
- Only planned times in UTC can match. Known time zone names are recognised, but the list is not complete.
- Code finds names by their form, tuned to my lab. It misses names such as `SRV01`, and reads the role "Virtual Machine Contributor" as "Contributor". Another company would have to adapt this first.
- Most test requests are about incidents that the practice requests also used, with other wording.
- No human analyst has used the notes yet, so their value in daily work is not measured.
- The same input can give slightly different answers, even with temperature 0 and a fixed seed.

## Run it

Needs Python 3.12 and [Ollama](https://ollama.com) with `qwen3:4b`. The tool itself uses only the Python standard library; pytest is for the tests.

```
python -m venv .venv
.venv\Scripts\pip install --only-binary :all: -r requirements.txt
.venv\Scripts\python -m pytest -q
.venv\Scripts\python -m triage INC-07
.venv\Scripts\python -m triage INC-03 --request R05
.venv\Scripts\python scripts\evaluate_requests.py practice reader
```

| Folder | Content |
|---|---|
| `triage/` | The tool: `request.py` (reads and compares requests), `core.py` (facts and note), `client.py` (local AI only), `checks.py` (sentence checks of version 2, for `--draft`) |
| `data/` | Cleaned incidents, rules, change requests (`requests.json`), attacks and test material of the older versions |
| `scripts/` | Evaluation, package vulnerability check, and the data cleaning (needs a private export, so it cannot be rerun from this repo alone) |
| `results/` | Raw AI answers and scores: `v1/` (still with the old ATT&CK IDs), `v2/` and `v3/` |

## Security of the tool

- The AI address is fixed to this computer, and proxy settings are ignored.
- In version 3 the AI can only pick from lists. Nothing it writes is executed. Links, HTML and control characters are made harmless in the note.
- Packages are pinned and checked against the OSV vulnerability database (`scripts/check_packages.py`).
