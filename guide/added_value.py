"""Does the model beat a simple rule, and is automatic closing safe? Training file only.

    python guide/added_value.py

Trained on the first 80% of the incidents in time, tuned on the next 10%, checked on the last 10%.
Simple rule: copy the most frequent label of earlier incidents with the same organization and title, else with the same title.
"""
import json
from pathlib import Path

import lightgbm as lgb
import numpy as np
import pandas as pd
from sklearn.metrics import f1_score

from baseline import SEED, add_encodings, group_id
from features import KEY, LABELS, incidents

ROOT = Path(__file__).resolve().parent.parent
TP = LABELS.index("TruePositive")
data = incidents(ROOT / "guide-data", "GUIDE_Train")
data = data[data.grade.notna()].sort_values("start", kind="stable").reset_index(drop=True)
y = data.grade.astype("object").map({n: i for i, n in enumerate(LABELS)}).to_numpy("int64")
a, b = int(len(data) * 0.8), int(len(data) * 0.9)
fit, tune, last = slice(0, a), slice(a, b), slice(b, None)


def history(columns):
    """Label counts per value in the training part, looked up for every incident."""
    ids = group_id(data, columns)
    table = pd.DataFrame(np.eye(3)[y[fit]], index=ids[fit]).groupby(level=0).sum()
    return table.reindex(ids).fillna(0).to_numpy()


own, title = history(["OrgId", "first_AlertTitle"]), history(["first_AlertTitle"])
seen, overall = own.sum(1), np.bincount(y[fit], minlength=3)
rule = np.where(seen[:, None] > 0, own, np.where(title.sum(1)[:, None] > 0, title, overall))
rule_p = (rule + 0.5) / (rule.sum(1, keepdims=True) + 1.5)

names, first, (second, third) = add_encodings(data[fit], y[fit], [data[tune], data[last]])
for c in ("first_Category", "first_MitreTechniques", "first_ThreatFamily"):
    data[c] = data[c].astype("category").cat.codes
use = [c for c in data.columns if c not in [*KEY, "start", "end", "grade", "grades"]]
matrix = lambda part, block: np.hstack([data.loc[data.index[part], use].to_numpy("float32"), block]).astype("float32")
model = lgb.LGBMClassifier(n_estimators=250, learning_rate=0.1, num_leaves=127, min_child_samples=50, subsample=0.8, subsample_freq=1, colsample_bytree=0.7, n_jobs=9, random_state=SEED, verbose=-1)
model.fit(matrix(fit, first), y[fit])
p = {"model": (model.predict_proba(matrix(tune, second)), model.predict_proba(matrix(last, third))), "simple rule": (rule_p[tune], rule_p[last])}

purity, n = own.max(1) / np.maximum(seen, 1), seen[last]
groups = {"all": n >= 0, "clear history (10 or more, 95% the same label)": (n >= 10) & (purity[last] >= 0.95), "mixed or short history": (n > 0) & ~((n >= 10) & (purity[last] >= 0.95)), "no history": n == 0}
out = {"checked incidents": len(data) - b}
for g, m in groups.items():
    out[g] = {"share": round(float(m.mean()), 3), **{f"macro F1, {k}": round(f1_score(y[last][m], v[1][m].argmax(1), average="macro"), 3) for k, v in p.items()}}

# Automatic closing: only as benign or false positive, only when the chance of a real attack looks small enough.
# The limit is chosen on the tuning part, then applied to the last part.
for name, (ptune, plast) in p.items():
    for allowed in (0.005, 0.01, 0.02):
        order = np.argsort(ptune[:, TP], kind="stable")
        risk = (y[tune][order] == TP).cumsum() / np.arange(1, len(order) + 1)
        ok = np.flatnonzero(risk <= allowed)
        limit = ptune[order[ok[-1]], TP] if len(ok) else -1
        closed = plast[:, TP] <= limit
        out[f"automatic closing, {name}, target {allowed:.1%} attacks among closed"] = {
            "closed": round(float(closed.mean()), 3), "attacks among closed": round(float((y[last][closed] == TP).mean()), 4) if closed.any() else None,
            "of all attacks, wrongly closed": round(float(closed[y[last] == TP].mean()), 4)}
(ROOT / "results/guide/added_value.json").write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")
print(json.dumps(out, indent=1))
