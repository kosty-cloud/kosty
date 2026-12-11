"""Offline tests: every report written to a filesystem path gets a .sha256 sidecar.

Covers the two writes that had none: `--save-to <local dir/file>` through
StorageManager._save_to_local_path, and `kosty audit --profiles` reports
through MultiProfileRunner.save_reports. Files live under tmp_path; no AWS.
"""

import asyncio
import hashlib

from kosty.core.multi_profile_runner import MultiProfileRunner
from kosty.core.reporter import CostOptimizationReporter
from kosty.core.storage import StorageManager


def _assert_sidecar(path):
    """Assert path has a sha256sum-compatible sidecar holding its digest and basename."""
    sidecar = path.with_name(path.name + ".sha256")
    assert sidecar.exists(), f"no sidecar for {path.name}"
    digest, name = sidecar.read_text(encoding="utf-8").strip().split("  ", 1)
    assert name == path.name
    assert digest == hashlib.sha256(path.read_bytes()).hexdigest()


def test_save_to_local_directory_writes_sidecar(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    dest = asyncio.run(StorageManager().save_file("{}", "kosty_ec2.json", "reports/", "json"))

    assert dest == str((tmp_path / "reports" / "kosty_ec2.json").resolve())
    _assert_sidecar(tmp_path / "reports" / "kosty_ec2.json")


def test_save_to_local_file_writes_sidecar(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    asyncio.run(StorageManager().save_file("a,b\n", "ignored.csv", "out/audit.csv", "csv"))

    _assert_sidecar(tmp_path / "out" / "audit.csv")


def test_multi_profile_reports_write_sidecars(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)   # reports are confined to the current directory (lot 169)
    reporter = CostOptimizationReporter()
    reporter.add_results("ec2", "audit", [{"Issue": "x", "severity": "low", "type": "cost"}],
                         "123456789012")
    runner = MultiProfileRunner(profiles=["prod"])
    runner.results["prod"] = {"profile": "prod", "status": "success", "reporter": reporter,
                              "total_issues": 1, "total_savings": 0.0,
                              "timestamp": "2026-01-01T00:00:00+00:00"}

    saved = runner.save_reports(output_format="all", output_dir=str(tmp_path / "output"))

    assert len(saved) == 3  # JSON, CSV, summary
    for path in saved:
        _assert_sidecar(tmp_path / "output" / path.rsplit("/", 1)[-1])
