"""Phase 5 reporting checks. No performance thresholds."""
from pathlib import Path
import csv
import pytest
from experiments.phase5 import audit, measure, summarize, FIELDS
from experiments.security_evaluation import evaluate
from src.protocol_header import Suite
from dataclasses import asdict


@pytest.mark.parametrize("issue", ["ok","duplicate","missing","wrong_state","wrong_verdict"])
def test_audit(tmp_path: Path, issue: str) -> None:
    rows = [asdict(r) for s in Suite for r in evaluate(s)]
    if issue == "duplicate":
        rows[-1] = rows[0]
    if issue == "missing":
        rows.pop()
    if issue == "wrong_state":
        rows[0]["output_state"] = "ABSENT"
    if issue == "wrong_verdict":
        rows[-1]["verdict"] = "FAIL"
    path = tmp_path/"test.csv"
    with path.open("w",newline="") as stream:
        writer = csv.DictWriter(stream,fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    if issue == "ok":
        assert audit(path)[0].startswith("80/80 PASS")
    else:
        with pytest.raises(ValueError):
            audit(path)


def test_summary() -> None:
    rows = [dict(group="payload",mode="demo",operation="encrypt",input_bytes=100,
                 extra_bytes=10,elapsed_ns=x) for x in (1000,2000,3000)]
    r, = summarize(rows)
    assert r["median_us"] == r["mean_us"] == 2
    assert r["sd_us"] == 1 and r["p95_us"] == pytest.approx(2.9)
    assert r["overhead_pct"] == 10


def test_quick() -> None:
    raw = measure(True)
    assert len(raw) == 210
    report = summarize(raw)
    assert len(report) == 54
    for row in report:
        expected = 3 if row["group"] == "payload" else 5
        assert row["count"] == expected
