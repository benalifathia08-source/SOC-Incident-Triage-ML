"""The README must say what the saved results say."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
README = (ROOT / "README.md").read_text(encoding="utf-8")
load = lambda name: json.loads((ROOT / f"results/guide/{name}.json").read_text(encoding="utf-8"))


def test_official_numbers():
    d = load("official_test")
    m, r = d["model"], d["simple rule"]
    low, high = m["95% interval"]
    tp = lambda x, k: f"{x['per_label']['TruePositive'][k]:.1%}"
    assert f"{d['scored']:,} incidents" in README and d["commit"][:7] in README
    assert f"| Macro F1 | {r['macro_f1']:.3f} | **{m['macro_f1']:.3f}** (95% interval {low:.3f} to {high:.3f}) |" in README
    assert f"| {r['macro_precision']:.3f} / {r['macro_recall']:.3f} | **{m['macro_precision']:.3f} / {m['macro_recall']:.3f}** |" in README
    assert f"| \"Attack\" is right | {tp(r, 'precision')} | **{tp(m, 'precision')}** |" in README
    assert f"| Attacks found | {tp(r, 'recall')} | **{tp(m, 'recall')}** |" in README


def test_closing_numbers():
    d = load("official_test")
    a, b = (d[f"closing, {k}"]["target 0.5%"] for k in ("simple rule", "model"))
    assert f"| Incidents closed | {a['closed']:.1%} | **{b['closed']:.1%}** |" in README
    assert f"| Attacks among the closed ones | {a['attacks among closed']:.2%} | **{b['attacks among closed']:.2%}** |" in README
    k = "of all attacks, wrongly closed"
    assert f"| Share of all attacks wrongly closed | {a[k]:.1%} | **{b[k]:.1%}** |" in README


def test_other_checks():
    last = load("improved_full")["last period"]
    new = load("official_test")["groups"]["organization not in the training data"]
    assert f"**{last['model']['all']['macro_f1']:.3f}**, simple rule {last['simple rule']['all']['macro_f1']:.3f}" in README
    assert f"{load('rehearsal')['model']['macro_f1']:.3f} on training incidents" in README
    assert f"scored {new['model']:.2f} on such incidents" in README and f"only {new['incidents']}." in README
    unseen = [load("baseline")[k]["organizations never seen"] for k in ("all features", "without automatic product verdicts")]
    assert f"only {unseen[0]['macro_f1']:.2f} to {unseen[1]['macro_f1']:.2f} on {unseen[0]['incidents']:,} incidents" in README
    assert load("leak_check")["incidents"]["in both files"] == 0
