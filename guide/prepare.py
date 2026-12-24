"""Turn the two GUIDE CSV files into compact Parquet files, in small pieces so that memory use stays low.

    python guide/prepare.py

Nothing is filtered here: later steps decide what to drop, so that every decision is visible in one place.
"""
import hashlib
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pyarrow as pa
import pyarrow.csv as pv
import pyarrow.parquet as pq

DATA = Path(__file__).resolve().parent.parent / "guide-data"
# read as text; numbers in these columns are anonymous labels, not quantities
TEXT = ("Category", "MitreTechniques", "IncidentGrade", "ActionGrouped", "ActionGranular", "EntityType", "EvidenceRole", "ThreatFamily", "ResourceType",
        "Roles", "AntispamDirection", "SuspicionLevel", "LastVerdict", "Usage", "Timestamp")


def convert(name: str) -> str:
    source, target = DATA / f"{name}.csv", DATA / f"{name}.parquet"
    with source.open("rb") as handle:
        header = handle.readline().decode("utf-8-sig").strip().split(",")
    types = {c: pa.string() if c in TEXT else pa.float64() if c == "EmailClusterId" else pa.int64() for c in header}
    reader = pv.open_csv(source, read_options=pv.ReadOptions(block_size=32 << 20), convert_options=pv.ConvertOptions(column_types=types, strings_can_be_null=True))
    rows = 0
    with pq.ParquetWriter(target, reader.schema, compression="zstd") as writer:
        for batch in reader:
            writer.write_batch(batch)
            rows += batch.num_rows
    with source.open("rb") as handle:
        digest = hashlib.file_digest(handle, "sha256").hexdigest()
    return f"{name}: {rows:,} rows, {len(header)} columns, sha256 {digest}"


if __name__ == "__main__":
    pa.set_cpu_count(6)
    with ThreadPoolExecutor(2) as pool:
        print("\n".join(pool.map(convert, sys.argv[1:] or ("GUIDE_Train", "GUIDE_Test"))))
