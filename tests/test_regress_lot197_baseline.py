"""Regression tests for lot 197 (3.14, axe A): `--baseline` / `--write-baseline`.

A baseline records accepted findings; `--baseline <file>` suppresses them on a
later run so only new findings surface (the CI "fail on what changed" pattern).
`--write-baseline <file>` snapshots the current findings. A finding's identity is
(check, account, region, resource) — ARN preferred, like `exclude.arns` — hashed
to a fingerprint, so two checks on one resource stay distinct.

Offline: the scan is replaced by findings fed through the real `_feed_reporter`
(so the baseline filter runs); sessions and the account id are fakes.
"""

import json

import pytest
from click.testing import CliRunner

from kosty.core import baseline as bl
from kosty.core.models import Finding, FindingType, Severity

ACCOUNT = "123456789012"


def _finding(check_id="aws-ec2-005", resource_id="i-abc", severity=Severity.HIGH,
             service="ec2", arn=""):
    return Finding(
        check_id=check_id, service=service, resource_id=resource_id, region="us-east-1",
        account_id=ACCOUNT, issue=f"{severity.value} issue", severity=severity,
        finding_type=FindingType.SECURITY, arn=arn,
    )


# ---------------------------------------------------------------------------
# 1. identity / fingerprint
# ---------------------------------------------------------------------------

def test_fingerprint_is_stable_and_distinct():
    fp = bl.finding_fingerprint
    assert fp('c', 'a', 'r', 'x') == fp('c', 'a', 'r', 'x')
    assert fp('c', 'a', 'r', 'x') != fp('c', 'a', 'r', 'y')
    assert fp('c1', 'a', 'r', 'x') != fp('c2', 'a', 'r', 'x')   # different checks, same resource


def test_identity_prefers_arn_then_resource_id():
    arn = 'arn:aws:ec2:us-east-1:123456789012:instance/i-abc'
    with_arn = _finding(arn=arn).to_dict()
    assert bl.identity_of(with_arn)[3] == arn
    without_arn = _finding(arn="").to_dict()
    assert bl.identity_of(without_arn)[3] == 'i-abc'


# ---------------------------------------------------------------------------
# 2. build / load round-trip
# ---------------------------------------------------------------------------

def test_build_then_load_round_trips(tmp_path):
    from datetime import datetime, timezone
    findings = [_finding(resource_id="i-1").to_dict(), _finding(resource_id="i-2").to_dict()]
    content = bl.build_baseline(findings, "3.13.1", datetime.now(timezone.utc))
    path = tmp_path / "base.json"
    path.write_text(content, encoding="utf-8")
    loaded = bl.load_baseline(str(path))
    assert loaded == {bl.fingerprint_of(f) for f in findings}


def test_build_is_deduped_and_stable(tmp_path):
    from datetime import datetime, timezone
    ts = datetime.now(timezone.utc)
    dup = [_finding(resource_id="i-1").to_dict(), _finding(resource_id="i-1").to_dict()]
    doc = json.loads(bl.build_baseline(dup, "3.13.1", ts))
    assert doc['finding_count'] == 1                        # deduped
    # same findings in a different order -> same findings list (sorted, stable)
    a = bl.build_baseline([_finding(resource_id="i-1").to_dict(), _finding(resource_id="i-2").to_dict()], "v", ts)
    b = bl.build_baseline([_finding(resource_id="i-2").to_dict(), _finding(resource_id="i-1").to_dict()], "v", ts)
    assert json.loads(a)['findings'] == json.loads(b)['findings']


def test_load_recomputes_missing_fingerprint(tmp_path):
    path = tmp_path / "hand.json"
    path.write_text(json.dumps({'findings': [
        {'check': 'aws-ec2-005', 'account': ACCOUNT, 'region': 'us-east-1', 'resource': 'i-abc'},
    ]}), encoding="utf-8")
    assert bl.load_baseline(str(path)) == {bl.finding_fingerprint('aws-ec2-005', ACCOUNT, 'us-east-1', 'i-abc')}


@pytest.mark.parametrize('write,match', [
    (None, "not found"),
    ("not json at all", "not valid JSON"),
    (json.dumps({"nope": 1}), "no 'findings' list"),
    (json.dumps({"findings": ["x"]}), "malformed finding entry"),
])
def test_load_errors_are_clear(tmp_path, write, match):
    path = tmp_path / "bad.json"
    if write is not None:
        path.write_text(write, encoding="utf-8")
    with pytest.raises(bl.BaselineError, match=match):
        bl.load_baseline(str(path))


# ---------------------------------------------------------------------------
# 3. the engine filter (_feed_reporter), the real suppression point
# ---------------------------------------------------------------------------

def _scanner(baseline=None):
    from kosty.core.engine_scanner import EngineScanner
    return EngineScanner(False, ['us-east-1'], 5, load_plugins=False, baseline=baseline)

def _count(reporter):
    return sum(cmd['count'] for acc in reporter.results.values()
               for svc in acc.values() for cmd in svc.values())


def _resource_ids(reporter):
    return {item.get('resource_id') or item.get('ResourceId')
            for acc in reporter.results.values() for svc in acc.values()
            for cmd in svc.values() for item in cmd.get('items', [])}


def test_feed_reporter_suppresses_baselined_findings():
    a, b = _finding(resource_id="i-1"), _finding(resource_id="i-2")
    fp_a = bl.finding_fingerprint(a.check_id, a.account_id, a.region, a.resource_id)
    scanner = _scanner(baseline={fp_a})
    scanner._feed_reporter([a, b])
    assert _count(scanner.reporter) == 1 and scanner.baseline_suppressed == 1
    # the *baselined* one (i-1) is gone; the new one (i-2) remains
    assert _resource_ids(scanner.reporter) == {"i-2"}


def test_feed_reporter_without_baseline_keeps_all():
    scanner = _scanner()
    scanner._feed_reporter([_finding(resource_id="i-1"), _finding(resource_id="i-2")])
    assert _count(scanner.reporter) == 2 and scanner.baseline_suppressed == 0


# ---------------------------------------------------------------------------
# 4. CLI: --baseline / --write-baseline on `kosty audit`
# ---------------------------------------------------------------------------

def _audit(tmp_path, monkeypatch, findings, extra_args):
    """Run `kosty audit` offline; *findings* go through the real _feed_reporter."""
    import kosty.cli as cli_mod
    from kosty.cli import cli, utils
    from kosty.core.engine_scanner import EngineScanner
    from kosty.providers.aws import session_utils
    from unittest.mock import MagicMock

    monkeypatch.chdir(tmp_path)
    (tmp_path / "kosty.yaml").write_text("default:\n  regions: [us-east-1]\n")

    async def fake_scan(self):
        self.errors = []
        self._feed_reporter(list(findings))   # real baseline/exclude filtering
        return self.reporter

    monkeypatch.setattr(EngineScanner, "_load_plugins", lambda self: None)
    monkeypatch.setattr(EngineScanner, "run_comprehensive_scan", fake_scan)
    session = MagicMock()
    session.region_name = "us-east-1"
    for module in (utils, cli_mod):
        monkeypatch.setattr(module, "session_or_exit", lambda ctx, cm, region=None: session)
    monkeypatch.setattr(session_utils, "get_account_id", lambda s: ACCOUNT)
    monkeypatch.setattr(session_utils, "rejected_credentials", lambda *a, **k: "")
    return CliRunner().invoke(cli, ["--config-file", "kosty.yaml", "audit", "--output", "console", *extra_args])


def _write_baseline_file(tmp_path, *findings):
    from datetime import datetime, timezone
    path = tmp_path / "base.json"
    path.write_text(bl.build_baseline([f.to_dict() for f in findings], "v", datetime.now(timezone.utc)),
                    encoding="utf-8")
    return path


def test_cli_baseline_suppresses_known_findings(tmp_path, monkeypatch):
    known = _finding(resource_id="i-known")
    path = _write_baseline_file(tmp_path, known)
    new = _finding(resource_id="i-new", severity=Severity.MEDIUM)
    # --verbose so the per-finding resource ids appear in the output
    result = _audit(tmp_path, monkeypatch, [known, new], ["--baseline", str(path), "--verbose"])
    assert result.exit_code == 0, result.output
    assert "1 finding(s) suppressed by baseline" in result.output
    assert "i-new" in result.output and "i-known" not in result.output


def test_cli_baseline_suppresses_before_fail_on(tmp_path, monkeypatch):
    crit = _finding(resource_id="i-crit", severity=Severity.CRITICAL)
    path = _write_baseline_file(tmp_path, crit)
    # the only critical is baselined -> --fail-on critical must not fire
    result = _audit(tmp_path, monkeypatch, [crit], ["--baseline", str(path), "--fail-on", "critical"])
    assert result.exit_code == 0, result.output
    # a NEW critical, not in the baseline, still fires
    new_crit = _finding(resource_id="i-crit2", severity=Severity.CRITICAL)
    result2 = _audit(tmp_path, monkeypatch, [crit, new_crit], ["--baseline", str(path), "--fail-on", "critical"])
    assert result2.exit_code == 6, result2.output


def test_cli_write_baseline_creates_a_usable_file(tmp_path, monkeypatch):
    out = tmp_path / "written.json"
    findings = [_finding(resource_id="i-1"), _finding(resource_id="i-2", severity=Severity.LOW)]
    result = _audit(tmp_path, monkeypatch, findings, ["--write-baseline", str(out)])
    assert result.exit_code == 0, result.output
    assert "Baseline written" in result.output and out.exists()
    loaded = bl.load_baseline(str(out))
    assert loaded == {bl.fingerprint_of(f.to_dict()) for f in findings}


def test_cli_baseline_missing_file_is_argument_error(tmp_path, monkeypatch):
    result = _audit(tmp_path, monkeypatch, [_finding()], ["--baseline", str(tmp_path / "nope.json")])
    assert result.exit_code == 2
    assert "not found" in result.output


def test_cli_baseline_and_write_baseline_are_exclusive(tmp_path, monkeypatch):
    result = _audit(tmp_path, monkeypatch, [_finding()],
                    ["--baseline", "a.json", "--write-baseline", "b.json"])
    assert result.exit_code == 2
    assert "cannot be used together" in result.output
