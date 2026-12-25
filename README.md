# Which security incidents can be closed safely? Triage on 1 million real incidents

[![Tests](https://github.com/benalifathia08-source/SOC-Incident-Triage-ML/actions/workflows/tests.yml/badge.svg)](https://github.com/benalifathia08-source/SOC-Incident-Triage-ML/actions/workflows/tests.yml)

A SOC gets more incidents than its analysts can read. Most are not attacks. This project trains a model that sorts them into **true positive** (attack), **benign positive** (real, but harmless) and **false positive**, and measures how many could be closed without a person, and **how many attacks that would miss**.

- **Data:** [Microsoft GUIDE](https://www.kaggle.com/datasets/Microsoft/microsoft-security-incident-prediction), real and anonymized incidents from thousands of organizations, labelled by their own analysts.
- **Model:** gradient-boosted trees (LightGBM). It trains on a laptop in about two minutes.
- **Status:** a study on recorded data. It is not connected to a live Sentinel workspace.

## Result

The official test file was used **once**, after the code was locked (commit `69e317d`): 303,220 incidents.

![Macro F1 of the model and of a simple rule, per group of incidents](docs/official-test.svg)

| | Simple rule | **Model** |
|---|---|---|
| Macro F1 | 0.830 | **0.936** (95% interval 0.925 to 0.946) |
| Macro precision / recall | 0.858 / 0.814 | **0.940 / 0.933** |
| "Attack" is right | 84.5% | **93.3%** |
| Attacks found | 75.9% | **90.1%** |

**Why a simple rule?** Organizations usually give the same alert the same label. So a rule that copies the usual past label is already good, and a model is only useful if it beats that rule. For half of the incidents (clear history) it does not matter which one you use. The model earns its place on alerts with mixed labels or no history.

## Closing incidents automatically

An incident is closed when the predicted chance of an attack is below a limit. The limit was chosen on training data, for at most 0.5% attacks among closed incidents.

| | Simple rule | **Model** |
|---|---|---|
| Incidents closed | 48.8% | **72.5%** |
| Attacks among the closed ones | 1.66% | **0.58%** |
| Share of all attacks wrongly closed | 3.9% | **2.0%** |

**The target was missed slightly** (0.58% instead of 0.5%). And 2.0% means that 1 attack in 50 is closed without a person. I would not switch this on alone: a SOC should still check a random sample of closed incidents, and never close some kinds of alert automatically.

## How it works

1. **One row per incident** (`guide/features.py`): kinds of alerts and evidence, number of devices, accounts and addresses, duration, time of day.
2. **What the team already knew** (`guide/history.py`): how the same organization labelled the same detector, the same alert, or the same device, account, address or file before. A label counts only **24 hours after** its incident ended. Nothing later is used, and tests compare this with a slow, obvious version.
3. **The model** gives a chance for each of the three labels.

## Is the score real?

| Check | Result |
|---|---|
| Same incident in both files | None. An incident is organization + number, because the numbers repeat across organizations |
| Columns filled in after the decision | Left out (`ActionGrouped`, `ActionGranular`) |
| Later incidents only | Trained on the first 80% in time, last 10% scored: **0.953**, simple rule 0.920 |
| Rehearsal before the official run | 0.932 on training incidents played as a test |
| Repeated official runs | The script refuses a second one |
| What did not help | Counting sudden bursts of alerts: tried on the tuning period, then rejected |

Versions were compared on a tuning period, never on the official test. All numbers are in [`results/guide/`](results/guide).

## Limits

- **New organizations:** the model needs an organization's own history. The first version scored only 0.39 to 0.40 on 55,272 incidents of organizations it had never seen. The final version scored 0.61 on such incidents in the official test, but there were only 465.
- **Same weeks:** the official test covers the same period as the training file. The check on later incidents covers only a few days. Nobody knows from this how fast the model ages.
- **Labels are opinions.** They come from analysts of many organizations, who can be wrong or use different rules. Copying them also copies their mistakes.
- **Labels are assumed to arrive 24 hours after an incident.** GUIDE does not say when they were really given.
- **Attackers:** nobody tested whether an attacker can imitate alerts that are usually closed. This is a real risk for any system that learns from past labels.
- The limit for closing would have to be chosen again for each organization.

## What I tried first

The first version used a small local language model on 35 incidents from my own Azure lab. Asked for a verdict, it called **all 35** false positives. Given a smaller job, comparing an incident with a written change request, it was useful for honest requests, but accepted 6 of 8 requests written to fool it.

I kept the code and all results: [docs/first-version.md](docs/first-version.md). The lesson led to this version: use enough real labelled data, compare with a simple rule, and count the missed attacks.

## Run it

Python 3.12 and 4 GB of disk. Tested on a laptop with 24 GB of memory. Download `GUIDE_Train.csv` and `GUIDE_Test.csv` from Kaggle into `guide-data/`.

```
python -m venv .venv
.venv\Scripts\pip install --only-binary :all: -r requirements-guide.txt
.venv\Scripts\python -m pytest -q
.venv\Scripts\python guide\prepare.py
.venv\Scripts\python guide\leak_check.py
.venv\Scripts\python guide\improve.py full --check
.venv\Scripts\python guide\final_test.py --rehearse
```

| Folder | Content |
|---|---|
| `guide/` | The current project |
| `results/guide/` | Every score, including rejected ideas |
| `triage/`, `data/`, `scripts/`, `results/v1` to `v3` | The first version |

Packages are pinned and checked against the OSV database (`scripts/check_packages.py`). One finding is open: CVE-2026-92786 in LightGBM 4.7.0, which has no fixed release yet. It needs a harmful model file, and this project never loads model files.

## Data and licence

GUIDE is published by Microsoft under CDLA-Permissive-2.0 and is not included here. Paper: *AI-Driven Guided Response for Security Operation Centers with Microsoft Copilot for Security*, [arXiv 2407.09017](https://arxiv.org/abs/2407.09017). My code has the licence in [LICENSE](LICENSE).

---
**Author:** Fathia Ben Ali · [LinkedIn](https://www.linkedin.com/in/fathia-ben-ali) · [All projects](https://github.com/benalifathia08-source)
