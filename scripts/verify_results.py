"""Reconcile the submitted Windows evidence with the dashboard and all statistics."""
import csv
import math
from collections import defaultdict
import json
from pathlib import Path
from experiments.phase5 import audit, summarize, SIZES
from src.protocol_header import Suite, header_size

ROOT = Path(__file__).resolve().parents[1]
REF = ROOT / "results" / "reference"


def require(ok, label):
    if not ok:
        raise ValueError(label)


def read(name):
    with (REF / name).open(encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def verify():
    for name in ("run.json", "phase4.csv", "summary.csv"):
        require((ROOT/"dashboard_data"/name).read_bytes() == (REF/name).read_bytes(), name)
    print("Phase 4", audit(REF/"phase4.csv")[0])
    meta = json.loads((REF/"run.json").read_text())
    require((meta["mode"], meta["rows"], meta["groups"]) == ("full",25500,74), "metadata")
    raw = read("raw.csv")
    require(len(raw) == 25500, "row count")
    expected = {}
    for suite in Suite:
        for op in ("generate","sender","receiver"):
            expected["keys",suite.name,op,0] = 1000
        for n in SIZES:
            for op in ("encrypt","decrypt"):
                expected["payload",suite.name,op,n] = 30
    for param in ("512","768","1024"):
        for op in ("keygen","encaps","decaps"):
            expected["E06",param,op,0] = 1000
    def key(row):
        return row["group"],row["mode"],row["operation"],int(row["input_bytes"])
    trials = defaultdict(set)
    for r in raw:
        k = key(r)
        num = int(r["trial"])
        require(1 <= num <= expected[k] and num not in trials[k], "trial sequence")
        trials[k].add(num)
        for col in ("elapsed_ns","input_bytes"):
            r[col] = int(r[col])
        require(r["elapsed_ns"] > 0, "timing")
        if k[0] == "payload":
            r["extra_bytes"] = int(r["extra_bytes"])
            require(r["extra_bytes"] == header_size(Suite[k[1]])+28, "overhead")
        else:
            require(not r["extra_bytes"], "unexpected overhead")
    require({k:len(v) for k,v in trials.items()} == expected, "coverage")
    saved = read("summary.csv")
    index = {key(row):row for row in saved}
    require(len(saved) == 74 and index.keys() == expected.keys(), "summary keys")
    for row in summarize(raw):
        ref = index[key(row)]
        for col in ("count","mean_us","median_us","sd_us","p95_us","extra_bytes","overhead_pct"):
            if row[col] == "":
                require(ref[col] == "", col)
            else:
                require(math.isclose(float(ref[col]),row[col],rel_tol=1e-10,abs_tol=1e-10), col)
    print("Phase 5 PASS | 25,500 observations | 74 groups | dashboard copies match")


if __name__ == "__main__":
    verify()
