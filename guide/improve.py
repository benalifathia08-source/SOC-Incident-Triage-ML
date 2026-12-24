"""Compare versions of the model. Training file only; the versions are compared on the tuning period.

    python guide/improve.py <version> [--check]      --check also scores the last period: only for the chosen version

Time order: first 80% training, next 10% tuning, last 10% check. Every version and the simple rule may use the same
earlier labels (known 24 hours after an incident ended).
"""
import json
import sys
import time
from pathlib import Path

import lightgbm as lgb
import numpy as np
import pandas as pd
from sklearn.metrics import f1_score

from features import KEY, LABELS, incidents
from history import history

ROOT = Path(__file__).resolve().parent.parent
G = ROOT / "guide-data"
SEED, TP = 7, LABELS.index("TruePositive")


def prepare(name="GUIDE_Train"):
    data = incidents(G, name).sort_values("start", kind="stable").reset_index(drop=True)
    y = data.grade.astype("object").map({n: i for i, n in enumerate(LABELS)}).fillna(-1).to_numpy("int64")
    past, raw = history([G / f"{name}.parquet"], data, y)
    return data, y, past, raw


def simple_rule(raw, prior):
    """Most frequent known label for the same organization and title, else for the title, else overall."""
    own, title = raw["org_title"], raw["title"]
    votes = np.where(own.sum(1)[:, None] > 0, own, np.where(title.sum(1)[:, None] > 0, title, prior * 1e-3))
    return (votes + 1e-3) / (votes.sum(1, keepdims=True) + 3e-3)


def columns(data, past, version):
    plain = data.drop(columns=[*KEY, "start", "end", "grade", "grades"]).copy()
    for c in ("first_Category", "first_MitreTechniques", "first_ThreatFamily"):
        plain[c] = pd.factorize(plain[c])[0]
    keep = list(past.columns)
    if version in ("basic", "basic+recent"):
        keep = [c for c in keep if not c.startswith(("same_", "set_", "org_set"))]
    if version == "basic":
        keep = [c for c in keep if "_3d" not in c and not c.endswith(("_newest", "_age"))]
    if version != "burst":
        keep = [c for c in keep if "_started_" not in c and not c.endswith("_gap")]
    return pd.concat([plain, past[keep]], axis=1).astype("float32")


def groups(raw):
    own = raw["org_title"]
    n, purity = own.sum(1), own.max(1) / np.maximum(own.sum(1), 1)
    clear = (n >= 10) & (purity >= 0.95)
    return {"all": np.ones(len(n), bool), "clear history": clear, "mixed or short history": (n > 0) & ~clear, "no history": n == 0}


def score(y, p, where, part):
    return {g: {"share": round(float(m[part].mean()), 3), "macro_f1": round(f1_score(y[part & m], p[m[part]].argmax(1), average="macro"), 4)} for g, m in where.items()}


def closing(ytune, ptune, ycheck, pcheck):
    out = {}
    for allowed in (0.005, 0.01):
        order = np.argsort(ptune, kind="stable")
        risk = (ytune[order] == TP).cumsum() / np.arange(1, len(order) + 1)
        ok = np.flatnonzero(risk <= allowed)
        closed = pcheck <= (ptune[order[ok[-1]]] if len(ok) else -1)
        out[f"target {allowed:.1%}"] = {"closed": round(float(closed.mean()), 3), "attacks among closed": round(float((ycheck[closed] == TP).mean()), 4), "of all attacks, wrongly closed": round(float(closed[ycheck == TP].mean()), 4)}
    return out


def fit(x, y, train, tune, threads=6, rounds=700, **more):
    settings = dict(objective="multiclass", num_class=3, learning_rate=0.06, num_leaves=127, min_data_in_leaf=60, bagging_fraction=0.8, bagging_freq=1, feature_fraction=0.5, lambda_l2=5, num_threads=threads, seed=SEED, verbose=-1, max_bin=127) | more
    a = lgb.Dataset(x[train], y[train], free_raw_data=True)
    return lgb.train(settings, a, rounds, valid_sets=[lgb.Dataset(x[tune], y[tune], reference=a)], callbacks=[lgb.early_stopping(40, verbose=False)])


def main():
    version, check, t = sys.argv[1], "--check" in sys.argv, time.time()
    data, y, past, raw = prepare()
    at = np.arange(len(y)) / len(y)
    train, tune, last = (at < 0.8) & (y >= 0), (at >= 0.8) & (at < 0.9) & (y >= 0), (at >= 0.9) & (y >= 0)
    where, rule = groups(raw), simple_rule(raw, np.bincount(y[train], minlength=3))
    frame = columns(data, past, version)
    model = fit(frame.to_numpy("float32"), y, train, tune)
    p = {k: model.predict(frame.to_numpy("float32")[m]) for k, m in (("tune", tune), ("last", last)) if k == "tune" or check}
    out = {"version": version, "rounds": model.best_iteration, "tuning": {"model": score(y, p["tune"], where, tune), "simple rule": score(y, rule[tune], where, tune)}}
    if check:
        out["last period"] = {"incidents": int(last.sum()), "model": score(y, p["last"], where, last), "simple rule": score(y, rule[last], where, last),
                              "closing, model": closing(y[tune], p["tune"][:, TP], y[last], p["last"][:, TP]), "closing, simple rule": closing(y[tune], rule[tune][:, TP], y[last], rule[last][:, TP])}
        gain = pd.Series(model.feature_importance("gain"), index=frame.columns)
        out["top features"] = (gain / gain.sum()).sort_values(ascending=False).head(12).round(3).to_dict()
        (ROOT / f"results/guide/improved_{version}.json").write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(out if check else {k: {g: v["macro_f1"] for g, v in s.items()} for k, s in out["tuning"].items()} | {"version": version, "rounds": model.best_iteration, "seconds": round(time.time() - t)}))


if __name__ == "__main__":
    main()
