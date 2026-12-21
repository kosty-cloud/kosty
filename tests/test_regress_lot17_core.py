"""Regression tests (lot 17): core / CLI / config findings of the third audit."""

import pathlib
import asyncio
import json
import os
import shutil
import subprocess
import time
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

from tests.aws_stubs import ACCOUNT_ID

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _yaml(tmp_path, text):
    path = tmp_path / "kosty.yaml"
    path.write_text(text, encoding="utf-8")
    return str(path)


def _cli(*args):
    from kosty.cli import cli
    return CliRunner().invoke(cli, list(args))


# --------------------------------------------------------------------------
# audit --profiles honours output / save_to / --verbose
# --------------------------------------------------------------------------

def _fake_runs(runner_cls_results):
    def run_parallel(self, *args, **kwargs):
        self.results = runner_cls_results
        return {}
    return run_parallel


def test_profiles_honour_group_output_and_yaml_save_to(tmp_path, monkeypatch):
    """Bug: `kosty --output json audit --profiles` ignored the group --output
    and kosty.yaml's save_to: it printed the console summary and wrote nothing."""
    monkeypatch.chdir(tmp_path)
    cfg = _yaml(tmp_path, "default:\n  save_to: yamldir/\nprofiles:\n  a: {}\n")
    with patch("kosty.core.multi_profile_runner.MultiProfileRunner.run_parallel", _fake_runs({})), \
            patch("kosty.core.multi_profile_runner.MultiProfileRunner.save_reports") as save, \
            patch("kosty.core.multi_profile_runner.MultiProfileRunner.print_summary") as summary:
        outcome = _cli("--config-file", cfg, "--output", "json", "audit", "--profiles")
    assert outcome.exit_code == 0, outcome.output
    summary.assert_not_called()
    assert save.call_args.kwargs == {"output_format": "json", "output_dir": "yamldir/",
                                     "allow_outside_cwd": False}   # lot 169: every file confined


def test_profiles_reject_an_invalid_output(tmp_path):
    cfg = _yaml(tmp_path, "default:\n  output: JSON\nprofiles:\n  a: {}\n")
    outcome = _cli("--config-file", cfg, "audit", "--profiles")
    assert outcome.exit_code == 1 and "output" in outcome.output


def test_profiles_verbose_prints_the_findings(tmp_path):
    cfg = _yaml(tmp_path, "profiles:\n  a: {}\n")
    reporter = MagicMock()
    with patch("kosty.core.multi_profile_runner.MultiProfileRunner.run_parallel",
               _fake_runs({"a": {"reporter": reporter, "errors": []}})), \
            patch("kosty.core.multi_profile_runner.MultiProfileRunner.print_summary"), \
            patch("kosty.cli._print_verbose_findings") as verbose:
        outcome = _cli("--config-file", cfg, "audit", "--profiles", "--verbose")
    assert outcome.exit_code == 0, outcome.output
    verbose.assert_called_once_with(reporter)


def test_profile_with_every_region_excluded_fails(tmp_path):
    """Bug: such a profile ran with regions=[] and counted as a success (exit
    0), while `kosty audit --profile a` exits 1. Expected: the profile fails."""
    from kosty.core.multi_profile_runner import MultiProfileRunner
    cfg = _yaml(tmp_path, "profiles:\n  a:\n    regions: [eu-west-1]\n    exclude:\n      regions: [eu-west-1]\n")
    result = MultiProfileRunner(config_file=cfg)._run_profile_audit("a", {})
    assert result["status"] == "error" and "region" in result["error"]


def test_profiles_report_write_error_exits_1(tmp_path, monkeypatch):
    # in tmp_path: `audit --profiles` validates (creates) ./output before the scan, and
    # this test left an empty output/ in the source root (audit 50)
    monkeypatch.chdir(tmp_path)
    cfg = _yaml(tmp_path, "profiles:\n  a: {}\n")
    with patch("kosty.core.multi_profile_runner.MultiProfileRunner.run_parallel", _fake_runs({})), \
            patch("kosty.core.multi_profile_runner.MultiProfileRunner.save_reports", side_effect=OSError("disk full")):
        outcome = _cli("--config-file", cfg, "audit", "--profiles", "--output", "json")
    assert outcome.exit_code == 1 and "disk full" in outcome.output
    assert not isinstance(outcome.exception, OSError)


# --------------------------------------------------------------------------
# kosty.yaml: account ids and validation
# --------------------------------------------------------------------------

def test_unquoted_account_id_with_leading_zero_is_rejected(tmp_path):
    """Bug: YAML reads 012345670123 as an octal number (1402433619): the
    excluded account was scanned. Expected: an explicit error asking to quote."""
    from kosty.core.config import ConfigManager
    from kosty.core.exceptions import ConfigValidationError
    with pytest.raises(ConfigValidationError, match="quote"):
        ConfigManager(_yaml(tmp_path, "exclude:\n  accounts: [012345670123]\n"))
    ok = ConfigManager(_yaml(tmp_path, "exclude:\n  accounts: [123456789012, '012345670123']\n"))
    assert ok.should_exclude_account("012345670123") and ok.should_exclude_account("123456789012")


@pytest.mark.parametrize("value", ["'../../etc'", "12345"])
def test_org_admin_account_id_must_be_12_digits(tmp_path, value):
    from kosty.core.config import ConfigManager
    from kosty.core.exceptions import ConfigValidationError
    with pytest.raises(ConfigValidationError, match="org_admin_account_id"):
        ConfigManager(_yaml(tmp_path, f"default:\n  org_admin_account_id: {value}\n"))


@pytest.mark.parametrize("body,message", [
    ("default:\n  save_to: 2026\n", "save_to"),
    ("default:\n  output: JSON\n", "output"),
    ("default:\n  duration_seconds: true\n", "duration_seconds"),
    ("thresholds:\n  ec2_cpu: true\n", "ec2_cpu"),
    ("default:\n  external_id: 42\n", "external_id"),
])
def test_wrong_types_are_config_errors(tmp_path, body, message):
    """Bug: save_to: 2026 crashed later with AttributeError; output was never
    validated; booleans passed as integers."""
    from kosty.core.config import ConfigManager
    from kosty.core.exceptions import ConfigValidationError
    with pytest.raises(ConfigValidationError, match=message):
        ConfigManager(_yaml(tmp_path, body))


def test_exclude_and_thresholds_under_default_are_honoured(tmp_path):
    """Bug: written under default: (as the other keys are), they were ignored."""
    from kosty.core.config import ConfigManager
    cm = ConfigManager(_yaml(tmp_path, "default:\n  exclude:\n    services: [ec2]\n  thresholds:\n    ec2_cpu: 7\n"))
    assert cm.get_exclusions()["services"] == ["ec2"]
    assert cm.get_threshold("ec2_cpu") == 7


def test_unknown_key_is_reported(tmp_path, capsys):
    from kosty.core.config import ConfigManager
    ConfigManager(_yaml(tmp_path, "default:\n  max_worker: 10\n"))
    assert "max_worker" in capsys.readouterr().err


def test_config_is_read_as_utf8(tmp_path, monkeypatch):
    """A UTF-8 kosty.yaml (accents in comments) failed on Windows (cp1252)."""
    import builtins
    from kosty.core.config import ConfigManager
    real_open = builtins.open
    seen = []

    def spy(file, mode='r', *args, **kwargs):
        if str(file).endswith("kosty.yaml"):
            seen.append(kwargs.get("encoding"))
        return real_open(file, mode, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", spy)
    ConfigManager(_yaml(tmp_path, "# région / équipe\ndefault: {}\n"))
    assert seen and all(e == "utf-8" for e in seen)


# --------------------------------------------------------------------------
# STS in the scan's region; refreshable credentials
# --------------------------------------------------------------------------

def _creds(minutes):
    return {"Credentials": {"AccessKeyId": "ASIA", "SecretAccessKey": "s", "SessionToken": "t",
                            "Expiration": datetime.now(timezone.utc) + timedelta(minutes=minutes)}}


def test_role_arn_uses_the_scan_region(tmp_path):
    """Bug: AssumeRole always went to us-east-1 (built-in default regions),
    whatever region: / --region said: GovCloud and China roles failed."""
    from kosty.core.config import ConfigManager
    cm = ConfigManager(_yaml(tmp_path, "default:\n  role_arn: arn:aws-us-gov:iam::123456789012:role/audit\n"
                                       "  region: us-gov-west-1\n"))
    with patch("kosty.providers.aws.assume.assumed_session") as assumed:
        cm.get_aws_session()
        cm.get_aws_session(region="us-gov-east-1")  # the scan's first region wins
    assert [c.args[3] for c in assumed.call_args_list] == ["us-gov-west-1", "us-gov-east-1"]


def test_assumed_session_calls_sts_in_the_region():
    from kosty.providers.aws.assume import assumed_session
    base = MagicMock()
    base.client.return_value.assume_role.return_value = _creds(60)
    session = assumed_session(base, "arn:aws-cn:iam::1:role/r", "kosty-x", "cn-north-1", 3600)
    assert base.client.call_args.kwargs == {"region_name": "cn-north-1"}
    assert session.region_name == "cn-north-1"


def test_cli_passes_the_first_scan_region_to_the_session(tmp_path):
    cfg = _yaml(tmp_path, "default: {}\n")
    with patch("kosty.core.config.ConfigManager.get_aws_session", side_effect=SystemExit(3)) as get:
        _cli("--config-file", cfg, "audit", "--region", "eu-west-3")
    assert get.call_args.kwargs.get("region") == "eu-west-3"


def test_assumed_session_credentials_refresh():
    """Bug: AssumeRole credentials were static: after ~1 h every remaining call
    of a long scan failed with ExpiredToken. Expected: refreshed before expiry."""
    from kosty.providers.aws.assume import assumed_session
    sts = MagicMock()
    sts.assume_role.side_effect = [_creds(1), _creds(60)]  # first one expires within the refresh window
    base = MagicMock()
    base.client.return_value = sts
    session = assumed_session(base, "arn:aws:iam::1:role/r", "kosty-test", "eu-west-1", 3600)
    frozen = session.get_credentials().get_frozen_credentials()
    assert frozen.access_key == "ASIA" and sts.assume_role.call_count == 2


def test_member_role_duration_and_external_id(tmp_path):
    """Bug: member accounts were assumed without DurationSeconds (always 1 h)
    and without an ExternalId, although the documented trust policy asks one."""
    from kosty.core.config import ConfigManager
    from kosty.core.engine_scanner import EngineScanner
    cm = ConfigManager(_yaml(tmp_path, "default:\n  duration_seconds: 1800\n  external_id: kosty-ext\n"))
    with patch.object(EngineScanner, "_load_plugins"):
        scanner = EngineScanner(True, ["eu-west-1"], 2, config_manager=cm, session=MagicMock())
    sts = MagicMock()
    sts.assume_role.return_value = _creds(60)
    session = MagicMock()
    session.client.return_value = sts
    with patch("kosty.providers.aws.session_utils.get_partition", return_value="aws"):
        asyncio.run(scanner._assume_role(session, "111111111111"))
    params = sts.assume_role.call_args.kwargs
    assert params["DurationSeconds"] == 1800 and params["ExternalId"] == "kosty-ext"


# --------------------------------------------------------------------------
# Organization: every account excluded
# --------------------------------------------------------------------------

def test_every_account_excluded_is_an_error(tmp_path):
    """Bug: `audit --organization` printed 'Scanning 0 accounts' and exited 0
    when every account was excluded; the per-service path exits 1."""
    from kosty.core.config import ConfigManager
    from kosty.core.engine_scanner import EngineScanner
    cm = ConfigManager(_yaml(tmp_path, "exclude:\n  accounts: ['111111111111']\n"))
    with patch.object(EngineScanner, "_load_plugins"):
        scanner = EngineScanner(True, ["eu-west-1"], 2, config_manager=cm, session=MagicMock())

    async def accounts(session):
        return ["111111111111"]

    scanner._list_org_accounts = accounts
    asyncio.run(scanner._run_organization_scan([]))
    assert "organization: no account to scan" in scanner.errors


# --------------------------------------------------------------------------
# IAM snapshot cache
# --------------------------------------------------------------------------

def test_expired_iam_snapshots_are_evicted(monkeypatch):
    """Bug: an organization scan kept every account's snapshot (and lock) in
    memory for the whole process."""
    from kosty.providers.aws.services.iam import _authz
    _authz._CACHE["old"] = (time.monotonic() - 10_000, object())
    _authz._KEY_LOCKS["old"] = __import__("threading").Lock()
    session = MagicMock()
    monkeypatch.setattr(_authz, "_session_key", lambda s: "new")
    monkeypatch.setattr(_authz, "_safe_fetch", lambda iam: object())
    _authz.snapshot(session, MagicMock())
    assert "old" not in _authz._CACHE and "old" not in _authz._KEY_LOCKS


# --------------------------------------------------------------------------
# Reports
# --------------------------------------------------------------------------

@pytest.mark.parametrize("value", ["\t=HYPERLINK(1)", "\r=1+1", "\n@SUM(A1)"])
def test_csv_injection_with_leading_whitespace(value):
    from kosty.core.reporter import sanitize_csv_field
    assert sanitize_csv_field(value).startswith("'")


def _s3_storage():
    from kosty.core.storage import StorageManager
    storage = StorageManager(session=MagicMock())
    storage.s3_client = MagicMock()
    return storage


def test_s3_prefix_probe_key():
    """Bug: s3://b/reports/ probed 'reports//kosty_access_test.txt'."""
    storage = _s3_storage()
    assert asyncio.run(storage._validate_s3_access("s3://b/reports/"))
    assert storage.s3_client.put_object.call_args.kwargs["Key"] == "reports/kosty_access_test.txt"


@pytest.mark.parametrize("target,filename,fmt,key", [
    ("s3://b/x/report.json", "kosty_full.json", "json", "x/report.json"),
    ("s3://b/x/report.json", "kosty_full.csv", "csv", "x/report.csv"),
    ("s3://b/x/", "kosty_full.json", "json", "x/kosty_full.json"),
    ("s3://b/x", "kosty_full.json", "json", "x/kosty_full.json"),
    ("s3://b", "kosty_full.json", "json", "kosty_full.json"),
])
def test_s3_report_key_like_a_local_path(target, filename, fmt, key):
    """Bug: s3://b/x/report.json saved 'x/report.json/<generated name>'; a
    local path uses report.json as the file name (extension per format)."""
    storage = _s3_storage()
    asyncio.run(storage._save_to_s3("{}", filename, target, fmt))
    assert storage.s3_client.put_object.call_args.kwargs["Key"] == key


def test_local_validation_keeps_an_existing_test_file(tmp_path, monkeypatch):
    """Bug: validating out/report.json wrote then deleted out/report.test,
    destroying a user file of that name."""
    from kosty.core.storage import StorageManager
    monkeypatch.chdir(tmp_path)
    (tmp_path / "out").mkdir()
    (tmp_path / "out" / "report.test").write_text("keep me")
    assert asyncio.run(StorageManager().validate_save_location("out/report.json"))
    assert (tmp_path / "out" / "report.test").read_text(encoding="utf-8") == "keep me"
    assert sorted(p.name for p in (tmp_path / "out").iterdir()) == ["report.test"]


# --------------------------------------------------------------------------
# MFA prompt without a terminal; retries left to the AWS configuration
# --------------------------------------------------------------------------

def test_mfa_prompt_without_terminal_is_a_credentials_error(tmp_path, monkeypatch):
    """Bug: in CI (no stdin) input() raised EOFError: a traceback, not exit 3."""
    from kosty.core.config import ConfigManager
    from kosty.core.exceptions import AuthenticationError
    cm = ConfigManager(_yaml(tmp_path, "default:\n  role_arn: arn:aws:iam::123456789012:role/r\n"
                                       "  mfa_serial: arn:aws:iam::123456789012:mfa/me\n"))

    def no_stdin(prompt=""):
        raise EOFError

    monkeypatch.setattr("builtins.input", no_stdin)
    with pytest.raises(AuthenticationError, match="MFA"):
        cm.get_aws_session()


def test_max_attempts_from_the_aws_configuration(tmp_path, monkeypatch):
    """Bug: total_max_attempts was always passed, silently overriding
    AWS_MAX_ATTEMPTS / the profile's max_attempts. Expected: they apply unless
    kosty.yaml sets max_retries."""
    import boto3
    from kosty.core.config import ConfigManager
    from kosty.providers.aws.boto_session import wrap_session
    monkeypatch.setenv("AWS_MAX_ATTEMPTS", "7")
    monkeypatch.delenv("AWS_RETRY_MODE", raising=False)
    session = boto3.Session(region_name="us-east-1", aws_access_key_id="AKIA", aws_secret_access_key="s")
    assert wrap_session(session).client("sts").meta.config.retries["total_max_attempts"] == 7
    explicit = ConfigManager(_yaml(tmp_path, "default:\n  max_retries: 2\n"))
    assert wrap_session(session, explicit).client("sts").meta.config.retries["total_max_attempts"] == 3


# --------------------------------------------------------------------------
# Dashboard: same savings as the CLI, per-service reports
# --------------------------------------------------------------------------

def _dashboard_js():
    text = pathlib.Path(os.path.join(ROOT, "dashboard", "index.html")).read_text(encoding="utf-8")
    start, end = text.index("// kosty:data-begin"), text.index("// kosty:data-end")
    return text[start:end]


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_dashboard_savings_match_the_cli():
    """Bug: the dashboard summed savings per finding (an idle + oversized
    instance counted twice, a stopped instance's volume and ebs-002 too) and
    loaded per-service reports (results is a list) as 0 findings."""
    item = lambda svc, rid, s, **kw: dict({"AccountId": ACCOUNT_ID, "Region": "us-east-1", "Service": svc,
                                          "ResourceId": rid, "type": "cost", "monthly_savings": s}, **kw)
    full = {"results": {ACCOUNT_ID: [item("EC2", "i-1", 100.0), item("EC2", "i-1", 60.0),
                                     item("EC2", "i-2", 50.0, priced_volumes={"vol-1": 50.0}),
                                     item("EBS", "vol-1", 10.0)]}}
    per_service = {"service": "ec2", "results": [item("EC2", "i-9", 5.0)]}
    script = _dashboard_js() + f"""
    const full = {json.dumps(full)};
    const single = {json.dumps(per_service)};
    console.log(JSON.stringify([getStats(full).totalMonthlySavings, getItems(single).length,
                                getStats(single).totalMonthlySavings]));
    """
    out = subprocess.run(["node", "-e", script], capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stderr
    assert json.loads(out.stdout) == [150.0, 1, 5.0]


def test_dashboard_external_assets_are_pinned_with_integrity():
    """Bug: react@18, @babel/standalone, chart.js and the Tailwind CDN were
    loaded unpinned and without Subresource Integrity, on a page that handles
    account data. Expected: exact versions and an integrity hash on each."""
    import re
    text = pathlib.Path(os.path.join(ROOT, "dashboard", "index.html")).read_text(encoding="utf-8")
    tags = re.findall(r"<(?:script|link)\b[^>]*(?:src|href)=\"https?://[^\"]+\"[^>]*>", text)
    assert tags
    for tag in tags:
        url = re.search(r"(?:src|href)=\"([^\"]+)\"", tag).group(1)
        assert re.search(r"@\d+\.\d+\.\d+|/\d+\.\d+\.\d+", url), f"unpinned: {url}"
        if any(url.startswith(host) for host in _NO_CORS_HOSTS):
            continue  # see test_dashboard_sri_only_on_cors_enabled_hosts
        assert 'integrity="sha384-' in tag and 'crossorigin="anonymous"' in tag, f"no SRI: {url}"


# Hosts that send no Access-Control-Allow-Origin header (checked with a real
# browser): a crossorigin/integrity script from them is blocked by CORS.
_NO_CORS_HOSTS = ("https://cdn.tailwindcss.com/",)


def test_dashboard_sri_only_on_cors_enabled_hosts():
    """Bug: the Tailwind Play CDN script got integrity + crossorigin="anonymous",
    but cdn.tailwindcss.com sends no CORS header: Chrome blocked the script and
    the dashboard rendered with no styling at all. Expected: that script stays
    pinned to an exact version but carries no integrity/crossorigin attribute."""
    import re
    text = pathlib.Path(os.path.join(ROOT, "dashboard", "index.html")).read_text(encoding="utf-8")
    tags = re.findall(r"<script\b[^>]*src=\"https?://[^\"]+\"[^>]*>", text)
    no_cors = [t for t in tags if any(h in t for h in _NO_CORS_HOSTS)]
    assert no_cors, "the Tailwind script is expected in the page"
    for tag in no_cors:
        assert "integrity=" not in tag and "crossorigin=" not in tag, tag
