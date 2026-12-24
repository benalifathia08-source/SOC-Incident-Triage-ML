"""What an analyst team could already know when an incident starts: the labels of earlier incidents.

A label counts as known DELAY after the last evidence of its incident. Nothing later is ever used.
"""
import numpy as np
import pandas as pd
import pyarrow.parquet as pq

from features import KEY

DELAY = pd.Timedelta(hours=24)
RECENT = pd.Timedelta(days=3)
ENTITIES = ["DeviceId", "AccountObjectId", "AccountName", "IpAddress", "Url", "Sha256", "FileName", "NetworkMessageId", "ApplicationId"]


def ns(series):
    return series.dt.tz_localize(None).to_numpy("datetime64[ns]").astype("int64")


def known(key, known_at, label, ask_key, ask_at):
    """Per question: how many earlier cases with this key were known, per label, and which label was the newest.

    label is -1 for an incident without a label. Returns counts (n, 3), newest label (-1 = none) and its age in hours.
    """
    use = label >= 0
    key, known_at, label = key[use], known_at[use], label[use]
    k = np.concatenate([key, ask_key])
    t = np.concatenate([known_at, ask_at])
    question = np.concatenate([np.zeros(len(key), "int8"), np.ones(len(ask_key), "int8")])
    order = np.lexsort((question, t, k))   # a label known at the very moment of the question counts
    k, t, question = k[order], t[order], question[order]
    lab = np.concatenate([label, np.full(len(ask_key), -1)])[order]
    first = np.r_[True, k[1:] != k[:-1]]
    group = np.maximum.accumulate(np.where(first, np.arange(len(k)), 0))
    counts = np.empty((len(k), 3), "float32")
    for i in range(3):
        hit = (lab == i).astype("int32")
        total = hit.cumsum()
        counts[:, i] = total - (total - hit)[group]
    at = np.maximum.accumulate(np.where(question == 0, np.arange(len(k)), -1))
    at = np.where(at >= group, at, -1)
    newest = np.where(at >= 0, lab[at], -1)
    age = np.where(at >= 0, (t - t[at]) / 3.6e12, np.nan)
    back = np.empty(len(k), "int64")
    back[order] = np.arange(len(k))
    back = back[len(key):]
    return counts[back], newest[back].astype("int8"), age[back].astype("float32")


def hashed(frame, columns):
    return pd.util.hash_pandas_object(frame[columns].astype("int64"), index=False).to_numpy()


def read(paths, columns):
    """Columns of one or more Parquet files, one after the other."""
    return pd.concat([pq.read_table(p, columns=columns).to_pandas() for p in paths], ignore_index=True)


def kinds_of_alerts(paths, data):
    """One number per incident for its full set of (detector, title), not only the first one."""
    rows = read(paths, [*KEY, "DetectorId", "AlertTitle"]).drop_duplicates()
    rows["h"] = hashed(rows, ["DetectorId", "AlertTitle"]) >> np.uint64(12)   # room for the sum, which ignores the order
    total = rows.groupby(KEY).h.sum()
    return total.reindex(pd.MultiIndex.from_frame(data[KEY])).to_numpy("uint64").astype("int64")


def history(paths, data, label):
    """data: incident table; label: 0, 1, 2 or -1, in the same order. Returns the history features."""
    known_at, start = ns(data.end) + DELAY.value, ns(data.start)
    work = data[["OrgId", "first_DetectorId", "first_AlertTitle"]].copy()
    work["set"] = kinds_of_alerts(paths, data)
    work["category"] = pd.factorize(data["first_Category"])[0]
    keys = {"org": ["OrgId"], "detector": ["first_DetectorId"], "title": ["first_AlertTitle"], "set": ["set"],
            "org_category": ["OrgId", "category"], "org_detector": ["OrgId", "first_DetectorId"],
            "org_title": ["OrgId", "first_AlertTitle"], "org_set": ["OrgId", "set"]}
    out, raw = {}, {}
    for name, columns in keys.items():
        h = hashed(work, columns)
        counts, newest, age = known(h, known_at, label, h, start)
        raw[name] = counts
        add(out, name, counts)
        if name.startswith("org_"):
            out[f"{name}_newest"], out[f"{name}_age"] = newest, age
            before, _, _ = known(h, known_at, label, h, start - RECENT.value)
            add(out, f"{name}_3d", counts - before)

    # Earlier incidents of the same organization with the same device, account, address, file, ...
    number = pd.Series(np.arange(len(data)), index=pd.MultiIndex.from_frame(data[KEY]))
    ids = read(paths, KEY)
    row = number.reindex(pd.MultiIndex.from_frame(ids)).to_numpy("int64")
    org = data.OrgId.to_numpy("int64")
    for c in ENTITIES:
        value = read(paths, [c])[c].to_numpy("int64")
        real = value != value.max()                       # the highest number stands for "empty"
        pair = np.unique(row[real] << 32 | value[real])
        i, v = pair >> 32, pair & 0xFFFFFFFF
        h = org[i] << 32 | v
        counts, newest, _ = known(h, known_at[i], label[i], h, start[i])
        total = np.stack([np.bincount(i, counts[:, j], len(data)) for j in range(3)], 1).astype("float32")
        add(out, f"same_{c}", total)
        out[f"same_{c}_seen"] = np.bincount(i, counts.sum(1) > 0, len(data)).astype("float32")
    for name in ("org", "org_title", "org_set", "title"):
        burst(out, name, hashed(work, keys[name]), start)
    return pd.DataFrame(out), raw


def burst(out, name, key, start):
    """How many incidents with this key started in the last hour or day, and how long ago the previous one. No labels."""
    order = np.lexsort((start, key))
    k, t = key[order], start[order]
    place = np.arange(len(k))
    _, first = np.unique(k, return_index=True)
    begin = np.repeat(first, np.diff(np.r_[first, len(k)]))
    shift = (t - t.min()) // 10**6                        # milliseconds, so that key and time fit in one number
    span = int(shift.max()) + 86_400_000 + 1
    number = np.repeat(np.arange(len(first)), np.diff(np.r_[first, len(k)]))
    assert float(len(first)) * span < 9e18
    line = number.astype("int64") * span + shift
    same_time = np.searchsorted(line, line, "left")       # incidents that start at the same moment are not "earlier"
    for hours in (1, 24):
        since = np.maximum(np.searchsorted(line, line - hours * 3_600_000, "left"), begin)
        value = np.empty(len(k), "float32")
        value[order] = np.log1p(same_time - since)
        out[f"{name}_started_{hours}h"] = value
    gap = np.where(same_time > begin, (t - t[np.maximum(same_time - 1, 0)]) / 3.6e12, np.nan)
    value = np.empty(len(k), "float32")
    value[order] = gap
    out[f"{name}_gap"] = value


def add(out, name, counts):
    n = counts.sum(1)
    for j, label in enumerate(("bp", "fp", "tp")):
        out[f"{name}_{label}"] = ((counts[:, j] + 1 / 3) / (n + 1)).astype("float32")
    out[f"{name}_n"] = np.log1p(n).astype("float32")
