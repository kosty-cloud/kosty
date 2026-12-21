"""Regression tests: loader, engine, storage, sidecars, exit codes, partitions (Lot 5).

Offline: no AWS call; botocore Stubber or MagicMock everywhere.
"""

import asyncio
import hashlib
import os
import sys
import threading
import time
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from click.testing import CliRunner

from kosty.core.models import CheckMetadata, Finding, FindingType, ScanResult, Severity
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS, stubbed_client

SERVICES_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'kosty', 'providers', 'aws', 'services'))


# --------------------------------------------------------------------------
# loader
# --------------------------------------------------------------------------

def test_concurrent_loads_never_see_a_partial_registry(clean_registry):
    """Bug: in --profiles mode a second thread saw modules already in sys.modules
    (inserted before exec_module finished) and scanned with a partial registry."""
    from kosty.core.loader import PluginLoader
    from kosty.core.registry import registry
    counts = []
    barrier = threading.Barrier(4)

    def load():
        barrier.wait()
        PluginLoader().load_directory(SERVICES_DIR)
        counts.append(registry.count)

    threads = [threading.Thread(target=load) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(set(counts)) == 1 and counts[0] >= 150


def _write_plugin_tree(root, helper_value):
    pkg = root / "kpkgtest"
    svc = pkg / "svc"
    svc.mkdir(parents=True)
    (pkg / "__init__.py").write_text("")
    (svc / "__init__.py").write_text("")
    (svc / "_helper.py").write_text(f"VALUE = {helper_value!r}  # helper module used by the check below\n")
    (svc / "check_x.py").write_text(
        "from kosty.core.registry import register_check\n"
        "from kosty.core.models import FindingType\n"
        "from kpkgtest.svc._helper import VALUE\n"
        "@register_check(check_id='test-int-001', service='TST', provider='aws',\n"
        "                finding_type=FindingType.SECURITY)\n"
        "def check(session, region, **kwargs):\n"
        "    return [VALUE]\n")
    return svc


def _manifest(svc):
    lines = []
    for name in sorted(os.listdir(svc)):
        if name.endswith('.py'):
            digest = hashlib.sha256((svc / name).read_bytes()).hexdigest()
            lines.append(f"{digest}  {name}")
    (svc / "plugins.sha256").write_text("\n".join(lines) + "\n")


def test_refused_helper_is_not_executed_through_a_sibling_import(clean_registry, tmp_path, monkeypatch):
    """Bug: a helper that failed the integrity check was still imported (and run)
    natively by a sibling check, bypassing the manifest — even in strict mode."""
    from kosty.core.loader import PluginLoader
    from kosty.core.registry import registry
    svc = _write_plugin_tree(tmp_path, "GOOD")
    _manifest(svc)
    (svc / "_helper.py").write_text("VALUE = 'TAMPERED'  # helper module used by the check below\n")
    monkeypatch.syspath_prepend(str(tmp_path))
    for name in [m for m in sys.modules if m.startswith("kpkgtest")]:
        del sys.modules[name]

    loader = PluginLoader()
    loader.load_directory(str(svc), strict=True)
    assert registry.get_check('test-int-001') is None
    assert any("Integrity check failed: _helper.py" in e for e in loader.errors)
    assert "kpkgtest.svc._helper" not in sys.modules
    for name in [m for m in sys.modules if m.startswith("kpkgtest")]:
        del sys.modules[name]


def test_already_imported_tampered_module_is_unregistered(clean_registry, tmp_path, monkeypatch):
    """Bug: a module already in sys.modules skipped verification entirely."""
    from kosty.core.loader import PluginLoader
    from kosty.core.registry import registry
    svc = _write_plugin_tree(tmp_path, "GOOD")
    _manifest(svc)
    monkeypatch.syspath_prepend(str(tmp_path))
    for name in [m for m in sys.modules if m.startswith("kpkgtest")]:
        del sys.modules[name]
    __import__("kpkgtest.svc.check_x")
    assert registry.get_check('test-int-001') is not None
    (svc / "check_x.py").write_text((svc / "check_x.py").read_text(encoding="utf-8") + "# edited\n")

    PluginLoader().load_directory(str(svc))
    assert registry.get_check('test-int-001') is None
    for name in [m for m in sys.modules if m.startswith("kpkgtest")]:
        del sys.modules[name]


def test_per_service_strict_mode_failure_is_reported_and_exits_non_zero(tmp_path, monkeypatch, clean_registry):
    """Bug: with strict_plugins and no readable manifest, `kosty ec2 audit` ran 0
    checks, reported no error and exited 0 with a clean result."""
    from kosty.cli import cli
    import kosty.cli.utils as cli_utils
    monkeypatch.setattr(cli_utils, "_PLUGIN_LOAD_ERRORS", None)
    cfg = tmp_path / "kosty.yaml"
    cfg.write_text("default:\n  strict_plugins: true\n")
    with patch("kosty.core.loader.PluginLoader._load_manifest", return_value=None), \
            patch("kosty.core.config.ConfigManager.get_aws_session", return_value=MagicMock()), \
            patch("kosty.cli.utils._run_scan", return_value=ScanResult()):
        outcome = CliRunner().invoke(cli, ["--config-file", str(cfg), "ec2", "audit"])
    assert outcome.exit_code == 1
    assert "Refused all plugins" in outcome.output
    assert "No issues found" not in outcome.output


# --------------------------------------------------------------------------
# engine
# --------------------------------------------------------------------------

def _stub(registry, check_id, func, service="EC2"):
    registry._checks[check_id] = {
        'metadata': CheckMetadata(check_id=check_id, service=service, provider="aws",
                                  finding_type=FindingType.COST),
        'func': func,
    }


def test_debug_timing_measures_the_check(clean_registry, capsys):
    """Bug: t0 was taken after future.result(), so every timing printed ~0.00s."""
    from kosty.core.engine import ScanEngine
    _stub(clean_registry, "t-slow", lambda session, region, **kw: time.sleep(0.25) or [])
    ScanEngine(max_workers=1).run_service(MagicMock(), ["us-east-1"], check_id="t-slow", debug=True)
    line = next(l for l in capsys.readouterr().err.splitlines() if "t-slow [us-east-1]" in l)
    assert float(line.rsplit("t=", 1)[1].rstrip("s")) >= 0.2


def test_org_scan_reports_unscanned_accounts_and_loader_errors_once(clean_registry):
    """Bug: an account whose AssumeRole failed was only printed (it looked like
    '0 issues'), and loader errors were repeated once per account."""
    from kosty.core.engine_scanner import EngineScanner
    _stub(clean_registry, "t-ok", lambda session, region, **kw: [])

    async def assume(session, account_id):
        if account_id == "222222222222":
            raise RuntimeError("AccessDenied on sts:AssumeRole")
        return MagicMock()

    with patch.object(EngineScanner, "_load_plugins"):
        scanner = EngineScanner(True, ["us-east-1"], 2, session=MagicMock())
    scanner._engine._loader._errors.append("Integrity check failed: x.py")
    with patch.object(EngineScanner, "_validate_organization_access", AsyncMock(return_value=True)), \
            patch.object(EngineScanner, "_list_org_accounts",
                         AsyncMock(return_value=["111111111111", "222222222222", "333333333333"])), \
            patch.object(EngineScanner, "_assume_role", AsyncMock(side_effect=assume)):
        asyncio.run(scanner.run_comprehensive_scan())
    assert any("222222222222: account not scanned" in e for e in scanner.errors)
    assert sum("Integrity check failed" in e for e in scanner.errors) == 1


def test_assume_role_uses_the_caller_partition():
    """Bug: the cross-account role ARN was hard-coded to arn:aws:, so GovCloud /
    China organization scans failed every AssumeRole."""
    from kosty.core.engine_scanner import EngineScanner
    from kosty.providers.aws import session_utils
    session_utils._cache.clear()
    session_utils._partition_cache.clear()
    sts, stub = stubbed_client("sts", "us-gov-west-1")
    stub.add_response("get_caller_identity", {"Account": ACCOUNT_ID, "UserId": "AIDA",
                                              "Arn": f"arn:aws-us-gov:iam::{ACCOUNT_ID}:user/a"})
    stub.add_response("assume_role", {"Credentials": {
        "AccessKeyId": "ASIAEXAMPLEEXAMPLE12", "SecretAccessKey": "s" * 40, "SessionToken": "t" * 20,
        "Expiration": "2030-01-01T00:00:00Z"}},
        {"RoleArn": "arn:aws-us-gov:iam::111111111111:role/OrganizationAccountAccessRole",
         "RoleSessionName": "kosty-111111111111", "DurationSeconds": 3600})
    session = MagicMock()
    session.client.return_value = sts
    with patch.object(EngineScanner, "_load_plugins"):
        scanner = EngineScanner(True, ["us-gov-west-1"], 1, session=session)
    with stub:
        asyncio.run(scanner._assume_role(session, "111111111111"))
    session_utils._cache.clear()
    session_utils._partition_cache.clear()


def test_govcloud_arn_exclusions_validate(tmp_path):
    from kosty.core.config import ConfigManager
    cfg = tmp_path / "kosty.yaml"
    cfg.write_text("default:\n  regions: [us-gov-west-1, cn-north-1]\nexclude:\n  arns:\n"
                   "    - 'arn:aws-us-gov:ec2:*:*:instance/*'\n    - 'arn:aws-cn:s3:::b'\n")
    ConfigManager(config_file=str(cfg))  # no ConfigValidationError


def test_role_arn_assumed_from_the_configured_aws_profile(tmp_path):
    """Bug: with role_arn and aws_profile both set, aws_profile was ignored as the
    source credentials of the AssumeRole call."""
    from kosty.core.config import ConfigManager
    cfg = tmp_path / "kosty.yaml"
    cfg.write_text("default:\n  role_arn: arn:aws:iam::111111111111:role/Audit\n"
                   "  aws_profile: jump\n  regions: [eu-west-3]\n")
    cm = ConfigManager(config_file=str(cfg))
    created = []

    def fake_session(**kwargs):
        created.append(kwargs)
        session = MagicMock()
        session.client.return_value.assume_role.return_value = {"Credentials": {
            "AccessKeyId": "a", "SecretAccessKey": "b", "SessionToken": "c",
            "Expiration": "2030-01-01T00:00:00Z"}}
        return session

    with patch("kosty.core.config.boto3.Session", side_effect=fake_session):
        cm.get_aws_session()
    assert created[0] == {"profile_name": "jump"}


# --------------------------------------------------------------------------
# storage and sidecars
# --------------------------------------------------------------------------

def test_network_timeout_returns_instead_of_hanging(tmp_path, monkeypatch):
    """Bug: `with ThreadPoolExecutor()` waited for the hung mkdir on exit, so a
    dead network mount hung the CLI forever (a 0.5s timeout fired after 3s)."""
    from pathlib import Path
    from kosty.core.storage import StorageManager
    release = threading.Event()
    monkeypatch.setattr(Path, "mkdir", lambda self, *a, **k: release.wait(10))
    start = time.monotonic()
    with pytest.raises(TimeoutError):
        asyncio.run(StorageManager()._create_directory_with_timeout(tmp_path / "x", timeout=0.3))
    assert time.monotonic() - start < 4  # hangs 10 s without the timeout; margin for a slow CI
    release.set()


def test_validate_save_location_reports_timeout(tmp_path, monkeypatch):
    """Bug (Python 3.10): asyncio.TimeoutError is not the builtin TimeoutError, so
    the timeout branch was skipped and an empty message was printed."""
    from kosty.core.storage import StorageManager

    async def boom(*a, **k):
        raise asyncio.TimeoutError()

    monkeypatch.chdir(tmp_path)
    manager = StorageManager()
    monkeypatch.setattr(manager, "_is_network_path", lambda p: True)
    monkeypatch.setattr(manager, "_create_directory_with_timeout", boom)
    assert asyncio.run(manager._validate_local_path(str(tmp_path / "out/"), allow_outside_cwd=True)) is False


def test_sidecar_hash_matches_the_bytes_on_disk(tmp_path, monkeypatch):
    """Bug: the file was written in text mode (locale encoding, CRLF on Windows)
    while the digest hashed content.encode('utf-8'), so sha256sum -c failed."""
    from kosty.core.reporter import _write_with_hash
    monkeypatch.chdir(tmp_path)   # reports are confined to the current directory (lot 169)
    target = tmp_path / "r.csv"
    content = "a,b\r\nnaïve,€\r\n"
    _write_with_hash(content, str(target))
    on_disk = target.read_bytes()
    assert on_disk == content.encode("utf-8")
    digest = (tmp_path / "r.csv.sha256").read_text(encoding="utf-8").split()[0]
    assert digest == hashlib.sha256(on_disk).hexdigest()


# --------------------------------------------------------------------------
# error classification and exit codes
# --------------------------------------------------------------------------

@pytest.mark.parametrize("code", ["AuthorizationError", "InvalidClientTokenId", "UnrecognizedClientException",
                                  "ExpiredToken", "ExpiredTokenException"])
def test_credential_and_sns_errors_are_surfaced(code):
    """Bug: these were treated as contained errors, so expired credentials
    produced '✅ No issues found'."""
    from botocore.exceptions import ClientError
    from kosty.providers.aws.error_utils import is_permission_error
    assert is_permission_error(ClientError({"Error": {"Code": code, "Message": "m"}}, "Op"))


def test_no_credentials_error_is_surfaced():
    from botocore.exceptions import NoCredentialsError
    from kosty.providers.aws.error_utils import is_permission_error
    assert is_permission_error(NoCredentialsError())


@pytest.mark.parametrize("message,code", [
    ("aws-ec2-001 [us-east-1]: ClientError: An error occurred (AccessDenied) when calling X", 4),
    ("aws-ec2-001 [us-east-1]: ClientError: An error occurred (ExpiredToken) when calling X", 3),
    ("aws-ec2-001 [us-east-1]: NoCredentialsError: Unable to locate credentials", 3),
    ("aws-ec2-001 [us-east-1]: EndpointConnectionError: Could not connect", 5),
    ("aws-ec2-001 [us-east-1]: KeyError: 'x' (check continued; results may be incomplete)", 0),
])
def test_exit_code_for_errors(message, code):
    from kosty.core.exit_codes import exit_code_for_errors
    assert exit_code_for_errors([message]) == code


def _service_cmd_with_errors(errors, monkeypatch, tmp_path, args=("ec2", "audit")):
    from kosty.cli import cli
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=MagicMock()), \
            patch("kosty.cli.utils._run_scan", return_value=ScanResult(errors=list(errors))):
        return CliRunner().invoke(cli, list(args))


def test_access_denied_exits_4_and_is_not_a_clean_result(monkeypatch, tmp_path):
    """Bug: exit code was always 0 and 'No issues found' was printed even when
    checks failed for permissions."""
    outcome = _service_cmd_with_errors(
        ["aws-ec2-001 [us-east-1]: ClientError: An error occurred (AccessDenied) when calling X"],
        monkeypatch, tmp_path)
    assert outcome.exit_code == 4
    assert "✅" not in outcome.output and "could not run" in outcome.output


def test_clean_scan_exits_0(monkeypatch, tmp_path):
    assert _service_cmd_with_errors([], monkeypatch, tmp_path).exit_code == 0


def test_bad_credentials_exit_3(monkeypatch, tmp_path):
    from kosty.cli import cli
    from kosty.core.exceptions import AuthenticationError
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    with patch("kosty.core.config.ConfigManager.get_aws_session", side_effect=AuthenticationError("nope")), \
            patch("kosty.cli.utils._run_scan") as scan:
        outcome = CliRunner().invoke(cli, ["ec2", "audit"])
    assert outcome.exit_code == 3
    scan.assert_not_called()


def test_full_audit_exit_code_follows_scan_errors(monkeypatch, tmp_path):
    from kosty.cli import cli
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    scanner = MagicMock()
    scanner.errors = ["aws-s3-003 [us-east-1]: ClientError: An error occurred (AccessDenied)"]

    async def scan():
        reporter = MagicMock()
        reporter.results = {}
        reporter.generate_summary_report.return_value = "summary"
        return reporter

    scanner.run_comprehensive_scan.side_effect = scan
    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=MagicMock()), \
            patch("kosty.core.engine_scanner.EngineScanner", return_value=scanner):
        outcome = CliRunner().invoke(cli, ["audit"])
    assert outcome.exit_code == 4


# --------------------------------------------------------------------------
# reports
# --------------------------------------------------------------------------

def test_csv_with_zero_findings_writes_a_header_only_file(tmp_path, monkeypatch):
    """Bug: --output csv with no finding printed nothing and wrote no file."""
    from kosty.cli.utils import _output_findings
    monkeypatch.chdir(tmp_path)
    assert _output_findings([], "EC2", "csv") is True
    files = list(tmp_path.glob("kosty_EC2_*.csv"))
    assert len(files) == 1
    assert files[0].read_text(encoding="utf-8").startswith("ARN,")


def test_json_save_failure_still_writes_csv_and_reports_failure(tmp_path, monkeypatch):
    from kosty.cli.utils import _output_findings
    from kosty.core.exceptions import SaveLocationError
    calls = []

    def persist(content, filename, save_to, file_format, allow_outside_cwd, session=None):
        calls.append(file_format)
        if file_format == "json":
            raise SaveLocationError("refused")
        return filename

    monkeypatch.setattr("kosty.cli.utils._persist_report", persist)
    finding = Finding(check_id="c", service="EC2", resource_id="i-1", region="us-east-1",
                      account_id=ACCOUNT_ID, issue="x", severity=Severity.LOW, finding_type=FindingType.COST)
    assert _output_findings([finding], "EC2", "all") is False
    assert calls == ["json", "csv"]


def test_ai_json_report_groups_findings_by_their_own_account(tmp_path, monkeypatch):
    """Bug: every finding of an org AI scan was filed under the first item's account."""
    from kosty.cli import cli
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    saved = {}

    def finding(account):
        return Finding(check_id="c", service="Bedrock", resource_id="r", region="us-east-1",
                       account_id=account, issue="x", severity=Severity.LOW, finding_type=FindingType.COST)

    def persist(content, filename, save_to, file_format, allow_outside_cwd, session=None):
        saved[file_format] = content
        return filename

    results = iter([ScanResult(findings=[finding("111111111111"), finding("222222222222")]), ScanResult()])
    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=MagicMock()), \
            patch("kosty.cli.ai_commands._run_scan", side_effect=lambda *a, **k: next(results)), \
            patch("kosty.cli.ai_commands._persist_report", side_effect=persist):
        outcome = CliRunner().invoke(cli, ["ai", "audit", "--output", "json"])
    assert outcome.exit_code == 0, outcome.output
    import json
    assert sorted(json.loads(saved["json"])["results"]) == ["111111111111", "222222222222"]


def test_new_user_with_unused_key_is_not_inactive():
    """Bug: a user created yesterday whose key was never used was 'inactive 90+
    days' (no activity date at all), and dates mixed naive local time with UTC."""
    from datetime import datetime, timedelta, timezone
    from kosty.providers.aws.services.iam.check_inactive_users import check_inactive_users
    now = datetime.now(timezone.utc)
    aws = StubbedAWS()
    iam = aws.stub("iam")
    iam.add_response("list_users", {"Users": [{"UserName": "new", "UserId": "AIDANEWNEWNEWNEWNEW1",
                                               "Arn": f"arn:aws:iam::{ACCOUNT_ID}:user/new", "Path": "/",
                                               "CreateDate": now - timedelta(days=1)}]})
    iam.add_response("list_access_keys", {"AccessKeyMetadata": [{
        "UserName": "new", "AccessKeyId": "AKIANEWNEWNEWNEWNEW1", "Status": "Active",
        "CreateDate": now - timedelta(days=1)}]}, {"UserName": "new"})
    iam.add_response("get_access_key_last_used", {"UserName": "new", "AccessKeyLastUsed": {
        "ServiceName": "N/A", "Region": "N/A"}}, {"AccessKeyId": "AKIANEWNEWNEWNEWNEW1"})
    with aws:
        assert check_inactive_users(session=aws.session, region=aws.region) == []
