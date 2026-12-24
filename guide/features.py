"""One row per incident, built only from what is known before an analyst decides.

Left out on purpose:
  - ActionGrouped, ActionGranular: the response, recorded after the decision
  - Usage: only says which part of the official test a row belongs to
IncidentId is not unique across organizations, so an incident is (OrgId, IncidentId).
"""
import numpy as np
import pandas as pd
import pyarrow.parquet as pq

KEY = ["OrgId", "IncidentId"]
LABELS = ["BenignPositive", "FalsePositive", "TruePositive"]
IDS = ["AlertId", "DetectorId", "AlertTitle", "DeviceId", "Sha256", "IpAddress", "Url", "AccountObjectId", "AccountName", "NetworkMessageId", "ApplicationId", "FileName", "CountryCode"]
KINDS = ["Category", "EntityType", "EvidenceRole", "SuspicionLevel", "LastVerdict"]   # few values: counted per incident
FIRST = ["DetectorId", "AlertTitle", "Category", "MitreTechniques", "ThreatFamily", "OSFamily", "CountryCode"]
VERDICTS = ("SuspicionLevel", "LastVerdict")   # automatic product verdicts: also tested without them


def load(path) -> pd.DataFrame:
    columns = [*KEY, "Timestamp", "IncidentGrade", *dict.fromkeys([*IDS, *KINDS, *FIRST])]
    df = pq.read_table(path, columns=columns, read_dictionary=[*KINDS, "IncidentGrade", "MitreTechniques", "ThreatFamily"]).to_pandas()
    for c in df.select_dtypes("int64"):
        df[c] = df[c].astype("int32")
    df["Timestamp"] = pd.to_datetime(df["Timestamp"], utc=True)
    return df


def build(df: pd.DataFrame) -> pd.DataFrame:
    df = df.sort_values("Timestamp", kind="stable")
    group = df.groupby(KEY, sort=True)
    out = pd.DataFrame({"rows": group.size(), "start": group["Timestamp"].min(), "end": group["Timestamp"].max()})
    out["grade"] = group["IncidentGrade"].first()
    out["grades"] = group["IncidentGrade"].nunique()
    number = group.ngroup().to_numpy()
    for c in IDS:   # distinct values per incident, much faster than groupby().nunique()
        pairs = np.unique(number.astype("int64") << 32 | df[c].to_numpy("int64"))
        out[f"n_{c}"] = np.bincount(pairs >> 32, minlength=len(out)).astype("int32")
    for c in KINDS:
        codes = df[c].astype("category").cat
        for code, value in enumerate(codes.categories):
            out[f"{c}={value}"] = np.bincount(number[(codes.codes == code).to_numpy()], minlength=len(out)).astype("int32")
    for c in FIRST:
        out[f"first_{c}"] = df[c].to_numpy()[np.unique(number, return_index=True)[1]] if df[c].dtype.kind in "iu" else group[c].first().astype("object")
    out["minutes"] = (out["end"] - out["start"]).dt.total_seconds() / 60
    out["hour"], out["weekday"] = out["start"].dt.hour, out["start"].dt.dayofweek
    return out.reset_index()


def incidents(folder, name: str) -> pd.DataFrame:
    """The incident table, built once and then read from disk. Delete the file after a change in this module."""
    target = folder / f"{name}_incidents.parquet"
    if not target.exists():
        build(load(folder / f"{name}.parquet")).to_parquet(target)
    return pd.read_parquet(target)
