"""Is the baseline score real? Looks for the ways in which it could be flattered. Official test labels are never read.

    python guide/leak_check.py
"""
import json
from pathlib import Path

import numpy as np
import pandas as pd
import pyarrow.parquet as pq

from features import KEY, LABELS, incidents

ROOT = Path(__file__).resolve().parent.parent
out = {}
train_keys = pq.read_table(ROOT / "guide-data/GUIDE_Train.parquet", columns=[*KEY, "AlertId", "Id"]).to_pandas()
test_keys = pq.read_table(ROOT / "guide-data/GUIDE_Test.parquet", columns=[*KEY, "AlertId", "Id"]).to_pandas()   # no labels
a, b = (pd.MultiIndex.from_frame(k[KEY].drop_duplicates()) for k in (train_keys, test_keys))
out["incidents"] = {"train": len(a), "test": len(b), "in both files": int(b.isin(a).sum())}
out["same incident number in several organizations"] = int((train_keys[KEY].drop_duplicates().IncidentId.value_counts() > 1).sum())
out["test organizations also in train"] = round(float(np.isin(test_keys.OrgId.unique(), train_keys.OrgId.unique()).mean()), 3)
pairs = train_keys.drop_duplicates([*KEY, "AlertId"])
out["alerts that belong to several incidents of one organization"] = int(pairs.duplicated(["OrgId", "AlertId"]).sum())
del train_keys, test_keys, pairs

data = incidents(ROOT / "guide-data", "GUIDE_Train")
out["incidents with several labels"] = int((data.grades > 1).sum())
data = data[data.grade.notna() & (data.grades == 1)].sort_values("start").reset_index(drop=True)
y = data.grade.astype("object").map({n: i for i, n in enumerate(LABELS)}).to_numpy("int64")
data["y"] = y
out["labels"] = {n: round(float((y == i).mean()), 3) for i, n in enumerate(LABELS)}

# Copies: the same organization and exactly the same content, ignoring times
content = [c for c in data.columns if c not in ("IncidentId", "start", "end", "grade", "grades", "minutes", "hour", "weekday", "y")]
key = pd.util.hash_pandas_object(data[content].astype({c: "str" for c in content if data[c].dtype == object}), index=False)
same = data.groupby(key.to_numpy()).y
out["incidents with an earlier look-alike in the same organization"] = round(float(key.duplicated().mean()), 3)
out["look-alikes that also have the label of the first one"] = round(float((data.y == same.transform("first"))[key.duplicated()].mean()), 3)

# How far does plain copying go? Predict the label of the previous incident with the same organization and title
previous = data.groupby(["OrgId", "first_AlertTitle"]).y.shift()
known = previous.notna()
out["previous incident with the same organization and title"] = {"exists for": round(float(known.mean()), 3), "same label": round(float((previous == data.y)[known].mean()), 3)}
data["day"] = data.start.dt.floor("D")
counts = data.day.value_counts().sort_index()
out["period"] = {"first": str(data.start.min()), "last": str(data.start.max()), "90% of the incidents start after": str(data.start.quantile(0.1)), "days with more than 1000 incidents": int((counts > 1000).sum())}
(ROOT / "results/guide").mkdir(parents=True, exist_ok=True)
(ROOT / "results/guide/leak_check.json").write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")
print(json.dumps(out, indent=1))
