"""Regression tests (lot 8): critical cache bug and regressions found in 3.8.0.

Offline: real boto3 sessions with dummy keys, botocore Stubber, CliRunner.
"""

import time
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import boto3
import pytest
from click.testing import CliRunner

from kosty.core.models import ScanResult
from kosty.providers.aws import session_utils
from kosty.providers.aws.boto_session import wrap_session
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS, stubbed_client


@pytest.fixture(autouse=True)
def _clear_caches():
    session_utils._cache.clear()
    session_utils._partition_cache.clear()
    yield
    session_utils._cache.clear()
    session_utils._partition_cache.clear()


def _session(access_key, account):
    """Real boto3 session whose STS client is stubbed to answer `account`."""
    session = boto3.Session(aws_access_key_id=access_key, aws_secret_access_key="secret",
                            region_name="us-east-1")
    sts, stub = stubbed_client("sts")
    for _ in range(400):
        stub.add_response("get_caller_identity", {"Account": account, "UserId": "AIDA",
                                                  "Arn": f"arn:aws:iam::{account}:user/u"})
    stub.activate()
    session.client = lambda *a, **k: sts  # instance override: every client is the stubbed STS
    return session, stub


# --------------------------------------------------------------------------
# 8.1 account-id cache
# --------------------------------------------------------------------------

def test_cache_key_comes_from_the_credentials_not_the_object_id():
    """Bug: _session_key called creds.resolve() (does not exist), fell back to
    id(session), and the per-check wrapper changed the id every time."""
    session, _ = _session("AKIAKEYONEKEYONE0001", "111111111111")
    key = session_utils._session_key(session)
    assert key != str(id(session))
    assert session_utils._session_key(wrap_session(session)) == key


def test_one_sts_call_for_many_wrapped_checks():
    session, stub = _session("AKIAKEYONEKEYONE0002", "111111111111")
    for _ in range(50):
        assert session_utils.get_account_id(wrap_session(session)) == "111111111111"
    assert len(stub._queue) == 399  # exactly one GetCallerIdentity consumed


def test_two_accounts_never_share_an_account_id():
    """Bug: once the wrapper of account A was garbage collected, account B's wrapper
    could get the same id() and therefore account A's cached AccountId."""
    a, _ = _session("AKIAACCOUNTAAAAAAAA1", "111111111111")
    b, _ = _session("AKIAACCOUNTBBBBBBBB2", "222222222222")
    for _ in range(200):
        wa = wrap_session(a)
        assert session_utils.get_account_id(wa) == "111111111111"
        del wa  # refcount frees it at once: its id() is free for the next wrapper
        wb = wrap_session(b)
        assert session_utils.get_account_id(wb) == "222222222222"
        del wb


def test_session_without_credentials_is_not_cached():
    session = MagicMock()
    session.get_credentials.return_value = None
    assert session_utils._session_key(session) is None


# --------------------------------------------------------------------------
# 8.2 credentials checked once, before scanning
# --------------------------------------------------------------------------

def _no_credentials_session():
    session = MagicMock()
    session.get_credentials.return_value = None
    return session


@pytest.mark.parametrize("args", [["ec2", "audit"], ["audit"], ["ai", "audit"]])
def test_missing_credentials_fail_fast_with_exit_3(tmp_path, monkeypatch, args):
    """Bug: with no credentials every check probed the credential chain (~6 s each)
    before failing; a full audit took minutes to report a credentials error."""
    from kosty.cli import cli
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=_no_credentials_session()), \
            patch("kosty.cli.utils._run_scan") as service_scan, \
            patch("kosty.cli.ai_commands._run_scan") as ai_scan, \
            patch("kosty.core.engine_scanner.EngineScanner") as scanner:
        start = time.monotonic()
        outcome = CliRunner().invoke(cli, args)
    assert outcome.exit_code == 3
    assert time.monotonic() - start < 2
    assert "credentials" in outcome.output.lower()
    service_scan.assert_not_called()
    ai_scan.assert_not_called()
    scanner.assert_not_called()


# --------------------------------------------------------------------------
# 8.3 exit codes
# --------------------------------------------------------------------------

def test_contained_endpoint_error_does_not_set_exit_5():
    """Bug: Bedrock in a region without an endpoint (contained error, the check
    continued) turned the whole audit into exit 5."""
    from kosty.core.exit_codes import exit_code_for_errors
    contained = ("aws-bedrock-001 [ap-east-2]: EndpointConnectionError: Could not connect"
                 " (check continued; results may be incomplete)")
    assert exit_code_for_errors([contained]) == 0
    assert exit_code_for_errors(["aws-ec2-001 [us-east-1]: EndpointConnectionError: Could not connect"]) == 5


@pytest.mark.parametrize("message", ["organization: access validation failed", "organization: no account to scan"])
def test_organization_failures_exit_1(message):
    from kosty.core.exit_codes import exit_code_for_errors
    assert exit_code_for_errors([message]) == 1


def test_full_audit_organization_access_failure_is_an_error(clean_registry):
    """Bug: `kosty audit --organization` returned an empty report and exit 0 when
    Organizations access failed."""
    import asyncio
    from unittest.mock import AsyncMock
    from kosty.core.engine_scanner import EngineScanner
    with patch.object(EngineScanner, "_load_plugins"):
        scanner = EngineScanner(True, ["us-east-1"], 1, session=MagicMock())
    with patch.object(EngineScanner, "_validate_organization_access", AsyncMock(return_value=False)):
        asyncio.run(scanner.run_comprehensive_scan())
    assert "organization: access validation failed" in scanner.errors
    with patch.object(EngineScanner, "_load_plugins"):
        scanner = EngineScanner(True, ["us-east-1"], 1, session=MagicMock())
    with patch.object(EngineScanner, "_validate_organization_access", AsyncMock(return_value=True)), \
            patch.object(EngineScanner, "_list_org_accounts", AsyncMock(return_value=[])):
        asyncio.run(scanner.run_comprehensive_scan())
    assert "organization: no account to scan" in scanner.errors


def _audit_with_scanner(scanner, tmp_path, monkeypatch, args=()):
    from kosty.cli import cli
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))

    async def scan():
        reporter = MagicMock()
        reporter.results = {}
        reporter.generate_summary_report.return_value = "summary"
        return reporter

    scanner.run_comprehensive_scan.side_effect = scan
    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=MagicMock()), \
            patch("kosty.core.engine_scanner.EngineScanner", return_value=scanner):
        return CliRunner().invoke(cli, ["audit", *args])


def test_full_audit_exits_1_when_plugins_were_refused(tmp_path, monkeypatch):
    """Bug: `kosty audit` ignored loader errors (strict mode / integrity) and exited 0,
    while the service commands exited 1."""
    scanner = MagicMock()
    scanner.errors = ["Refused all plugins in /x: no readable plugins.sha256 (strict mode)"]
    scanner.loader_errors = list(scanner.errors)
    assert _audit_with_scanner(scanner, tmp_path, monkeypatch).exit_code == 1


def test_profiles_mode_reports_permission_errors(tmp_path, monkeypatch):
    """Bug: under --profiles every profile's scanner.errors was dropped, so AccessDenied
    exited 0 (4 without --profiles)."""
    from kosty.cli import cli
    monkeypatch.chdir(tmp_path)
    cfg = tmp_path / "kosty.yaml"
    cfg.write_text("default: {}\nprofiles:\n  p1: {}\n")

    def fake_scanner(*a, **k):
        scanner = MagicMock()
        scanner.errors = ["aws-s3-003 [us-east-1]: ClientError: An error occurred (AccessDenied)"]

        async def scan():
            reporter = MagicMock()
            reporter.results = {}
            return reporter

        scanner.run_comprehensive_scan.side_effect = scan
        return scanner

    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=MagicMock()), \
            patch("kosty.core.multi_profile_runner.EngineScanner", side_effect=fake_scanner):
        outcome = CliRunner().invoke(cli, ["--config-file", str(cfg), "audit", "--profiles"])
    assert outcome.exit_code == 4, outcome.output


# --------------------------------------------------------------------------
# 8.4 WAF associations
# --------------------------------------------------------------------------

def _acl(name):
    return {"Name": name, "Id": f"id-{name}", "Description": "acl", "LockToken": "t",
            "ARN": f"arn:aws:wafv2:eu-west-1:{ACCOUNT_ID}:regional/webacl/{name}/id-{name}"}


def test_unsupported_resource_type_is_skipped_not_unknown():
    """Bug: in a region without App Runner / Verified Access, the InvalidParameter
    answer for that resource type made the association 'unknown', so an
    unassociated ACL was never reported."""
    from kosty.providers.aws.services.waf._acls import REGIONAL_RESOURCE_TYPES
    from kosty.providers.aws.services.waf.check_unassociated_acls import check_unassociated_acls
    aws = StubbedAWS(region="eu-west-1")
    waf = aws.stub("wafv2")
    acl = _acl("lonely")
    waf.add_response("list_web_acls", {"WebACLs": [acl]}, {"Scope": "REGIONAL"})
    for resource_type in REGIONAL_RESOURCE_TYPES:
        if resource_type in ("APP_RUNNER_SERVICE", "VERIFIED_ACCESS_INSTANCE"):
            waf.add_client_error("list_resources_for_web_acl", "WAFInvalidParameterException",
                                 expected_params={"WebACLArn": acl["ARN"], "ResourceType": resource_type})
        else:
            waf.add_response("list_resources_for_web_acl", {"ResourceArns": []},
                             {"WebACLArn": acl["ARN"], "ResourceType": resource_type})
    with aws:
        findings = check_unassociated_acls(session=aws.session, region="eu-west-1", primary_region="us-east-1")
    assert [f.resource_id for f in findings] == ["lonely"]


def test_newer_resource_types_are_checked():
    """Bug: AMPLIFY / ELB_PROXY / AGENTCORE_GATEWAY associations were not looked at,
    so such ACLs were reported HIGH 'not associated'."""
    from kosty.providers.aws.services.waf._acls import REGIONAL_RESOURCE_TYPES
    assert {"ELB_PROXY", "AGENTCORE_GATEWAY"} <= set(REGIONAL_RESOURCE_TYPES)


# --------------------------------------------------------------------------
# 8.5 snapshots
# --------------------------------------------------------------------------

NOW = datetime.now(timezone.utc)
OLD = NOW - timedelta(days=400)


def _snap(snap_id, volume_id, start, size=100):
    return {"SnapshotId": snap_id, "VolumeId": volume_id, "VolumeSize": size, "StartTime": start,
            "State": "completed", "OwnerId": ACCOUNT_ID}


def _old_snapshots(snapshots, images=()):
    from kosty.providers.aws.services.snapshots_svc.check_old_snapshots import check_old_snapshots
    aws = StubbedAWS()
    ec2 = aws.stub("ec2")
    ec2.add_response("describe_snapshots", {"Snapshots": snapshots}, {"OwnerIds": [ACCOUNT_ID]})
    ec2.add_response("describe_images", {"Images": list(images)}, {"Owners": ["self"], "IncludeDisabled": True})
    with aws:
        return check_old_snapshots(session=aws.session, region=aws.region)


def test_snapshot_of_a_disabled_ami_is_not_deletable():
    """Bug: describe_images omitted IncludeDisabled, so snapshots backing disabled
    AMIs were reported as deletable with savings."""
    image = {"ImageId": "ami-1", "BlockDeviceMappings": [{"DeviceName": "/dev/xvda",
                                                         "Ebs": {"SnapshotId": "snap-ami"}}]}
    assert _old_snapshots([_snap("snap-ami", "vol-1", OLD)], images=[image]) == []


def test_copied_snapshots_are_not_grouped_by_the_placeholder_volume():
    """Bug: copies share the placeholder VolumeId vol-ffffffff, so unrelated copies
    were grouped as one chain and only one got savings."""
    findings = _old_snapshots([_snap("snap-a", "vol-ffffffff", OLD, 100),
                               _snap("snap-b", "vol-ffffffff", OLD - timedelta(days=1), 200)])
    assert sorted(f.monthly_savings for f in findings) == [5.0, 10.0]


# --------------------------------------------------------------------------
# 8.6 kosty.yaml output / save_to for service commands
# --------------------------------------------------------------------------

def test_service_command_uses_yaml_output_and_save_to(tmp_path, monkeypatch):
    """Bug: service commands ignored `output:` and `save_to:` from kosty.yaml (only
    `kosty audit` read them), although the release notes said they apply."""
    from kosty.cli import cli
    monkeypatch.chdir(tmp_path)
    cfg = tmp_path / "kosty.yaml"
    cfg.write_text("default:\n  output: json\n  save_to: reports/\n")
    seen = {}

    def output(findings, service, out, save_to=None, **kw):
        seen.update(output=out, save_to=save_to)
        return True

    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=MagicMock()), \
            patch("kosty.cli.utils._run_scan", return_value=ScanResult()), \
            patch("kosty.cli.utils._output_findings", side_effect=output):
        outcome = CliRunner().invoke(cli, ["--config-file", str(cfg), "ec2", "audit"])
    assert outcome.exit_code == 0, outcome.output
    assert seen == {"output": "json", "save_to": "reports/"}


def test_service_command_flag_beats_yaml_output(tmp_path, monkeypatch):
    from kosty.cli import cli
    monkeypatch.chdir(tmp_path)
    cfg = tmp_path / "kosty.yaml"
    cfg.write_text("default:\n  output: json\n")
    seen = {}

    def output(findings, service, out, save_to=None, **kw):
        seen["output"] = out
        return True

    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=MagicMock()), \
            patch("kosty.cli.utils._run_scan", return_value=ScanResult()), \
            patch("kosty.cli.utils._output_findings", side_effect=output):
        CliRunner().invoke(cli, ["--config-file", str(cfg), "ec2", "audit", "--output", "console"])
    assert seen["output"] == "console"
