"""Regression tests for Phase 4 reporting and failure detection."""
import csv
from pathlib import Path
import pytest
from experiments import security_evaluation as ev
from src.protocol_header import Suite


@pytest.mark.parametrize("suite", list(Suite))
def test_matrix(suite: Suite) -> None:
    rows = ev.evaluate(suite)
    assert len(rows) == len({r.case for r in rows}) == 16
    assert all(r.verdict == "PASS" for r in rows)
    assert sum(r.observed == "REJECTED" and r.output_state == "ABSENT" for r in rows) == 14
    assert any(r.case == "valid" and r.output_state == "EXACT" for r in rows)
    assert any(r.case == "existing_output" and r.output_state == "PRESERVED" for r in rows)


def test_unexpected_output_is_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    def faulty(source: Path, output: Path, *args, **kwargs) -> None:
        output.write_bytes(b"unexpected output")
        raise ev.EnvelopeError("rejected")
    monkeypatch.setattr(ev, "decrypt_file", faulty)
    assert all(r.verdict == "FAIL" for r in ev.evaluate(Suite.HYBRID768))


def test_report_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(ev, "evaluate", lambda s: [
        ev.Result(s.name, "valid", "ACCEPTED", "REJECTED", "ABSENT", "FAIL")])
    assert ev.main() == 1
    with next((tmp_path / "results/raw").glob("phase4_*.csv")).open() as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == 5 and all(r["verdict"] == "FAIL" for r in rows)
