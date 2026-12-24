"""First baseline, on the official TRAINING file only. The official test file is not read here.

    python guide/baseline.py [incidents to use, default all]

One model, checked on three groups that it never saw: other incidents of the same organizations and period,
organizations that are not in the training part, and the last days of the period.
"""
import json
import sys
import time
from pathlib import Path

import lightgbm as lgb
import numpy as np
import pandas as pd
from sklearn.metrics import f1_score, precision_recall_fscore_support

from features import KEY, LABELS, VERDICTS, incidents

ROOT = Path(__file__).resolve().parent.parent
SEED = 7
ENCODED = {"org": ["OrgId"], "detector": ["first_DetectorId"], "title": ["first_AlertTitle"], "org_detector": ["OrgId", "first_DetectorId"], "org_title": ["OrgId", "first_AlertTitle"]}


def group_id(frame, columns):
    return pd.util.hash_pandas_object(frame[columns].astype("int64"), index=False).to_numpy()


def encode(train_ids, y, ids, prior, weight=10.0):
    """How often each label occurred for this value in the training part, pulled to the average when there are few cases."""
    table = pd.DataFrame(np.eye(3)[y], index=train_ids).groupby(level=0).agg("sum")
    counts = table.sum(axis=1).to_numpy()
    rates = pd.DataFrame((table.to_numpy() + weight * prior) / (counts[:, None] + weight), index=table.index).assign(n=counts)
    found = rates.reindex(ids).to_numpy()
    missing = np.isnan(found[:, 0])
    found[missing] = [*prior, 0]
    return found


def add_encodings(train, y, others, folds=5):
    """Training rows get rates from the other folds, so that no incident sees its own label."""
    rng = np.random.default_rng(SEED)
    fold, prior = rng.integers(0, folds, len(train)), np.bincount(y, minlength=3) / len(y)
    names, parts, rest = [], [], [[] for _ in others]
    for name, columns in ENCODED.items():
        ids, block = group_id(train, columns), np.zeros((len(train), 4))
        for k in range(folds):
            block[fold == k] = encode(ids[fold != k], y[fold != k], ids[fold == k], prior)
        parts.append(block)
        names += [f"{name}_{x}" for x in ("bp", "fp", "tp", "n")]
        for i, other in enumerate(others):
            rest[i].append(encode(ids, y, group_id(other, columns), prior))
    return names, np.hstack(parts), [np.hstack(r) for r in rest]


def report(y, p):
    guess = p.argmax(1)
    precision, recall, f1, _ = precision_recall_fscore_support(y, guess, labels=[0, 1, 2], zero_division=0)
    out = {"incidents": len(y), "macro_f1": round(f1_score(y, guess, average="macro"), 4), "macro_precision": round(precision.mean(), 4), "macro_recall": round(recall.mean(), 4)}
    out["per_label"] = {n: {"precision": round(a, 3), "recall": round(b, 3)} for n, a, b in zip(LABELS, precision, recall)}
    order, right = np.argsort(-p.max(1)), None
    right = (guess == y)[order].cumsum() / np.arange(1, len(y) + 1)
    out["share_handled_at_precision"] = {str(t): round(float((np.flatnonzero(right >= t)[-1] + 1) / len(y)) if (right >= t).any() else 0.0, 3) for t in (0.90, 0.95)}
    return out


def main():
    t = time.time()
    data = incidents(ROOT / "guide-data", "GUIDE_Train")
    info = {"incidents": len(data), "without_label": int(data.grade.isna().sum()), "with_more_than_one_label": int((data.grades > 1).sum())}
    data = data[data.grade.notna() & (data.grades == 1)].reset_index(drop=True)
    if len(sys.argv) > 1:
        data = data.sample(min(int(sys.argv[1]), len(data)), random_state=SEED).reset_index(drop=True)
    print(f"{time.time() - t:.0f}s", info, flush=True)

    rng = np.random.default_rng(SEED)
    orgs = data.OrgId.unique()
    new_org = data.OrgId.isin(rng.choice(orgs, len(orgs) // 10, replace=False)).to_numpy()
    late = (data.start > data.start.quantile(0.9)).to_numpy() & ~new_org
    same = (rng.random(len(data)) < 0.1) & ~new_org & ~late
    parts = {"same period and organizations": same, "organizations never seen": new_org, "last days": late}
    fit = ~(new_org | late | same)
    y = data.grade.astype("object").map({n: i for i, n in enumerate(LABELS)}).to_numpy("int64")
    encoded, train_block, blocks = add_encodings(data[fit], y[fit], [data[m] for m in parts.values()])

    for c in ("first_Category", "first_MitreTechniques", "first_ThreatFamily"):
        data[c] = data[c].astype("category").cat.codes
    plain = [c for c in data.columns if c not in [*KEY, "start", "end", "grade", "grades"]]
    results = {"data": info, "trained_on": int(fit.sum())}
    majority = np.eye(3)[np.full(len(y), np.bincount(y[fit]).argmax())]
    results["always the most frequent label"] = {n: report(y[m], majority[m])["macro_f1"] for n, m in parts.items()}
    for title, drop in (("all features", ()), ("without automatic product verdicts", VERDICTS)):
        use = [c for c in plain if not c.startswith(tuple(f"{d}=" for d in drop) or "\0")]
        model = lgb.LGBMClassifier(n_estimators=300, learning_rate=0.1, num_leaves=127, min_child_samples=50, subsample=0.8, subsample_freq=1, colsample_bytree=0.7, n_jobs=9, random_state=SEED, verbose=-1)
        model.fit(np.hstack([data.loc[fit, use].to_numpy("float32"), train_block]).astype("float32"), y[fit])
        results[title] = {n: report(y[m], model.predict_proba(np.hstack([data.loc[m, use].to_numpy("float32"), b]).astype("float32"))) for (n, m), b in zip(parts.items(), blocks)}
        gain = pd.Series(model.booster_.feature_importance("gain"), index=[*use, *encoded]).sort_values(ascending=False)
        results[title]["top features"] = (gain / gain.sum()).head(10).round(3).to_dict()
        print(f"{time.time() - t:.0f}s", title, {n: results[title][n]["macro_f1"] for n in parts}, flush=True)
    (ROOT / "results/guide").mkdir(parents=True, exist_ok=True)
    (ROOT / "results/guide/baseline.json").write_text(json.dumps(results, indent=1) + "\n", encoding="utf-8")
    print(json.dumps(results, indent=1))


if __name__ == "__main__":
    main()
