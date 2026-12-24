"""The one and only run on Microsoft's official test file. Everything below was fixed before that run.

    python guide/final_test.py --rehearse      a random 30% of the TRAINING incidents plays the test file
    python guide/final_test.py --official      refuses to run when a result already exists

Model: version "full" of improve.py, 598 rounds (found on the tuning period), trained on the first 90% of the training
file in time. The limits for automatic closing come from the last 10%. The history uses training labels only, 24 hours
after the end of an incident: labels of the test file are used for scoring and nothing else.
"""
import json
import subprocess
import sys
import time

import lightgbm as lgb
import numpy as np
import pandas as pd
from sklearn.metrics import confusion_matrix, f1_score, precision_recall_fscore_support

from features import LABELS, incidents
from history import history
from improve import G, ROOT, SEED, TP, closing, columns, groups, simple_rule

ROUNDS = 598
SETTINGS = dict(objective="multiclass", num_class=3, learning_rate=0.06, num_leaves=127, min_data_in_leaf=60, bagging_fraction=0.8, bagging_freq=1, feature_fraction=0.5, lambda_l2=5, num_threads=11, seed=SEED, verbose=-1, max_bin=127)


def report(y, p, org):
    guess = p.argmax(1)
    precision, recall, f1, n = precision_recall_fscore_support(y, guess, labels=[0, 1, 2], zero_division=0)
    # 95% interval: draw whole organizations, because incidents of one organization resemble each other
    code, names = pd.factorize(org)
    table = np.bincount(code * 9 + y * 3 + guess, minlength=9 * len(names)).reshape(-1, 3, 3)
    rng, runs = np.random.default_rng(SEED), []
    for _ in range(500):
        c = table[rng.integers(0, len(names), len(names))].sum(0)
        runs.append(np.mean(2 * np.diag(c) / np.maximum(c.sum(0) + c.sum(1), 1)))
    return {"macro_f1": round(float(f1.mean()), 4), "95% interval": [round(float(q), 4) for q in np.quantile(runs, [0.025, 0.975])],
            "macro_precision": round(float(precision.mean()), 4), "macro_recall": round(float(recall.mean()), 4),
            "per_label": {name: {"precision": round(float(a), 4), "recall": round(float(b), 4), "incidents": int(k)} for name, a, b, k in zip(LABELS, precision, recall, n)},
            "confusion (rows = truth, columns = answer)": confusion_matrix(y, guess, labels=[0, 1, 2]).tolist()}


def main():
    official, t = sys.argv[1:] == ["--official"], time.time()
    if not official and sys.argv[1:] != ["--rehearse"]:
        sys.exit(__doc__)
    target = ROOT / "results/guide" / ("official_test.json" if official else "rehearsal.json")
    if official and target.exists():
        sys.exit("The official test was already used. It runs only once.")
    git = lambda *a: subprocess.run(["git", *a], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()
    if official and git("status", "--porcelain", "guide"):
        sys.exit("Commit the code first: the official run must belong to one exact version.")

    if official:
        data = pd.concat([incidents(G, "GUIDE_Train").assign(test=False), incidents(G, "GUIDE_Test").assign(test=True)], ignore_index=True)
        paths = [G / "GUIDE_Train.parquet", G / "GUIDE_Test.parquet"]
    else:
        data, paths = incidents(G, "GUIDE_Train"), [G / "GUIDE_Train.parquet"]
        data["test"] = np.random.default_rng(SEED).random(len(data)) < 0.3
    data = data.sort_values("start", kind="stable").reset_index(drop=True)
    kinds = [c for c in data.columns if "=" in c]
    data[kinds] = data[kinds].fillna(0)                   # a kind that occurs in only one of the files
    test = data.pop("test").to_numpy(bool)
    truth = data.grade.astype("object").map({n: i for i, n in enumerate(LABELS)}).fillna(-1).to_numpy("int64")
    past, raw = history(paths, data, np.where(test, -1, truth))
    x = columns(data, past, "full").to_numpy("float32")

    own = np.flatnonzero(~test)
    cut = own[int(len(own) * 0.9)]
    place = np.arange(len(data))
    train, limit, check = ~test & (place < cut) & (truth >= 0), ~test & (place >= cut) & (truth >= 0), test & (truth >= 0)
    rule = simple_rule(raw, np.bincount(truth[train], minlength=3))
    model = lgb.train(SETTINGS, lgb.Dataset(x[train], truth[train]), ROUNDS)
    p, p_limit = model.predict(x[check]), model.predict(x[limit])
    np.savez_compressed(G / f"{target.stem}_answers.npz", p=p, rule=rule[check], y=truth[check], org=data.OrgId.to_numpy()[check], incident=data.IncidentId.to_numpy()[check])
    model.save_model(G / f"{target.stem}_model.txt")

    y, org = truth[check], data.OrgId.to_numpy()[check]
    where = {g: m[check] for g, m in groups(raw).items() if g != "all"}
    where["organization not in the training data"] = ~np.isin(org, data.OrgId.to_numpy()[train | limit])
    f1 = lambda q, m: round(float(f1_score(y[m], q[m].argmax(1), labels=[0, 1, 2], average="macro", zero_division=0)), 4)
    out = {"run": target.stem, "commit": git("rev-parse", "HEAD"), "trained on": int(train.sum()), "scored": int(check.sum()), "without label, not scored": int((test & (truth < 0)).sum()),
           "model": report(y, p, org), "simple rule": report(y, rule[check], org),
           "groups": {g: {"incidents": int(m.sum()), "share": round(float(m.mean()), 3), "model": f1(p, m), "simple rule": f1(rule[check], m)} for g, m in where.items()},
           "closing, model": closing(truth[limit], p_limit[:, TP], y, p[:, TP]), "closing, simple rule": closing(truth[limit], rule[limit][:, TP], y, rule[check][:, TP]),
           "seconds": round(time.time() - t)}
    target.write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
