"""Regression tests for lot 24 (3.11.0): tests, docs and packaging findings of the 4th audit.

The first section protects CRITICAL / HIGH branches that a mutation (the
branch disabled or inverted) left the whole suite green.
"""

import pathlib
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

from tests.aws_stubs import ACCOUNT_ID, StubbedAWS

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NOW = datetime.now(timezone.utc)


# --------------------------------------------------------------------------
# 1. Branches no test protected
# --------------------------------------------------------------------------

@pytest.mark.parametrize("group_policies,flagged", [
    ([{"PolicyName": "AdministratorAccess", "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}], True),
    ([{"PolicyName": "ReadOnlyAccess", "PolicyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}], False),
])
def test_iam_008_fallback_admin_through_a_group(group_policies, flagged):
    """iam-008 fallback path (no GetAccountAuthorizationDetails): a user who is
    administrator only through a group, without MFA."""
    from kosty.providers.aws.services.iam import _authz
    from kosty.providers.aws.services.iam.check_admin_no_mfa import check_admin_no_mfa
    module = sys.modules[check_admin_no_mfa.__module__]   # patch.object: see the elasticache test
    _authz.clear_cache()
    aws = StubbedAWS()
    iam = aws.stub("iam")
    iam.add_client_error("get_account_authorization_details", "AccessDenied",
                         expected_params={"Filter": ["User", "Role", "Group", "LocalManagedPolicy"]})
    iam.add_response("list_users", {"Users": [{"UserName": "bob", "UserId": "AIDAXXXXXXXXXXXXXXXXX", "Path": "/",
                                               "Arn": f"arn:aws:iam::{ACCOUNT_ID}:user/bob", "CreateDate": NOW}]})
    # 3.13.1 (lot 65): the fallback reads the user's policies through _get_actions
    # (Deny statements included), no AdministratorAccess-by-name shortcut.
    iam.add_response("list_user_policies", {"PolicyNames": []}, {"UserName": "bob"})
    iam.add_response("list_attached_user_policies", {"AttachedPolicies": []}, {"UserName": "bob"})
    iam.add_response("list_groups_for_user", {"Groups": [{"GroupName": "admins", "GroupId": "AGPAXXXXXXXXXXXXXXXXX",
                                                          "Path": "/", "Arn": "arn:aws:iam::1:group/admins",
                                                          "CreateDate": NOW}]}, {"UserName": "bob"})
    iam.add_response("list_group_policies", {"PolicyNames": []}, {"GroupName": "admins"})
    iam.add_response("list_attached_group_policies", {"AttachedPolicies": group_policies}, {"GroupName": "admins"})
    if not flagged:
        arn = group_policies[0]["PolicyArn"]
        iam.add_response("get_policy", {"Policy": {"PolicyName": "ReadOnlyAccess", "Arn": arn,
                                                   "DefaultVersionId": "v1"}}, {"PolicyArn": arn})
        iam.add_response("get_policy_version", {"PolicyVersion": {"VersionId": "v1", "Document": json.dumps({
            "Statement": [{"Effect": "Allow", "Action": ["s3:Get*", "ec2:Describe*"], "Resource": "*"}]})}},
            {"PolicyArn": arn, "VersionId": "v1"})
    if flagged:   # an admin: its boundary is read (lot 179), none here
        iam.add_response("get_user", {"User": {"UserName": "bob", "UserId": "AIDAXXXXXXXXXXXXXXXXX", "Path": "/",
                                               "Arn": f"arn:aws:iam::{ACCOUNT_ID}:user/bob", "CreateDate": NOW}},
                         {"UserName": "bob"})
        iam.add_response("list_mfa_devices", {"MFADevices": []}, {"UserName": "bob"})
    with aws:
        findings = check_admin_no_mfa(session=aws.session, region=aws.region)
    assert [f.resource_id for f in findings] == (["bob"] if flagged else [])


@pytest.mark.parametrize("encrypted,flagged", [(False, True), (True, False)])
def test_elasticache_001_replication_group_encryption(encrypted, flagged):
    from kosty.providers.aws.services.elasticache.check_no_encryption_at_rest import check_no_encryption_at_rest
    # patch.object on the module: on Python 3.10, patch("pkg.mod.name") looks the plugin
    # module up as an attribute of its package, which the plugin loader may not have set.
    module = sys.modules[check_no_encryption_at_rest.__module__]
    aws = StubbedAWS()
    ec = aws.stub("elasticache")
    ec.add_response("describe_replication_groups", {"ReplicationGroups": [
        {"ReplicationGroupId": "rg", "AtRestEncryptionEnabled": encrypted}]})
    ec.add_response("describe_cache_clusters", {"CacheClusters": []}, {"ShowCacheNodeInfo": False})
    with aws, patch.object(module, "standalone_clusters", return_value=[]):
        ec.assert_no_pending_responses = lambda: None
        findings = check_no_encryption_at_rest(session=aws.session, region=aws.region)
    assert [(f.resource_id, f.severity.value) for f in findings] == ([("rg", "high")] if flagged else [])


@pytest.mark.parametrize("ignore_public_acls,flagged", [(True, False), (False, True)])
def test_s3_005_account_ignore_public_acls(ignore_public_acls, flagged):
    """Account-level IgnorePublicAcls neutralises every ACL grant."""
    from kosty.providers.aws.services.s3 import _regions
    from kosty.providers.aws.services.s3.check_public_write import check_public_write
    _regions.clear_cache()
    aws = StubbedAWS()
    aws.stub("s3control").add_response("get_public_access_block", {"PublicAccessBlockConfiguration": {
        "BlockPublicAcls": False, "IgnorePublicAcls": ignore_public_acls,
        "BlockPublicPolicy": False, "RestrictPublicBuckets": False}}, {"AccountId": ACCOUNT_ID})
    s3 = aws.stub("s3")
    s3.add_response("list_buckets", {"Buckets": [{"Name": "b"}]})
    if flagged:
        s3.add_client_error("get_public_access_block", "NoSuchPublicAccessBlockConfiguration",
                            expected_params={"Bucket": "b"})
        s3.add_response("get_bucket_acl", {"Owner": {"ID": "o"}, "Grants": [{"Grantee": {
            "Type": "Group", "URI": "http://acs.amazonaws.com/groups/global/AllUsers"}, "Permission": "WRITE"}]},
            {"Bucket": "b"})
        s3.add_response("get_bucket_location", {"LocationConstraint": "eu-west-1"}, {"Bucket": "b"})
    from kosty.providers.aws.error_utils import collect_contained_errors
    with aws, collect_contained_errors("aws-s3-005", "us-east-1") as errors:
        findings = check_public_write(session=aws.session, region=aws.region)
    assert [f.severity.value for f in findings] == (["critical"] if flagged else [])
    # account-wide IgnorePublicAcls: no bucket is even read (no unexpected call)
    assert errors.messages == []


@pytest.mark.parametrize("days_left,severity", [(3, "critical"), (10, "high"), (20, "medium"), (60, None)])
def test_acm_001_expiry_severity(days_left, severity):
    from kosty.providers.aws.services.acm.check_expiring_certificates import check_expiring_certificates
    aws = StubbedAWS()
    aws.stub("acm").add_response("list_certificates", {"CertificateSummaryList": [{
        "CertificateArn": "arn:aws:acm:us-east-1:1:certificate/c", "DomainName": "example.com",
        "NotAfter": NOW + timedelta(days=days_left, hours=12)}]},
        {"CertificateStatuses": ["ISSUED", "EXPIRED"], "Includes": {"keyTypes": pytest.importorskip(
            "kosty.providers.aws.services.acm.check_expiring_certificates").ALL_KEY_TYPES}})
    with aws:
        findings = check_expiring_certificates(session=aws.session, region=aws.region)
    assert [f.severity.value for f in findings] == ([severity] if severity else [])


# --------------------------------------------------------------------------
# 2. --save-to without a file output
# --------------------------------------------------------------------------

def test_save_to_implies_a_file_output(tmp_path, monkeypatch):
    """Bug: `kosty <service> audit --save-to DIR` (documented without
    --output) wrote nothing and said nothing: the default output is console.
    Expected: --save-to implies JSON, with a notice."""
    from kosty.cli import cli
    from kosty.core.models import ScanResult
    monkeypatch.chdir(tmp_path)
    config = tmp_path / "kosty.yaml"
    config.write_text("default: {}\n")
    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=MagicMock()), \
            patch("kosty.core.engine.ScanEngine.run_service", return_value=ScanResult()):
        outcome = CliRunner().invoke(cli, ["--config-file", str(config), "acm", "audit", "--save-to", "out/"])
    assert outcome.exit_code == 0, outcome.output
    assert "--save-to" in outcome.output and "json" in outcome.output.lower()
    assert list((tmp_path / "out").glob("*.json"))


# --------------------------------------------------------------------------
# 3. Invalid access keys are a credentials error
# --------------------------------------------------------------------------

@pytest.mark.parametrize("code", ["InvalidClientTokenId", "SignatureDoesNotMatch", "UnrecognizedClientException"])
def test_invalid_keys_exit_3_before_the_scan(tmp_path, code):
    """Bug: wrong access keys were "permission denied" (exit 4) on every check,
    with a "0 issues" report; the docs list credential errors as exit 3.
    Expected: STS rejecting the keys stops the run with exit 3. (Per check,
    InvalidClientTokenId stays a permission error: AWS also returns it for a
    region that is not enabled.)"""
    from botocore.exceptions import ClientError
    from kosty.cli import cli
    config = tmp_path / "kosty.yaml"
    config.write_text("default: {}\n")
    session = MagicMock()
    session.client.return_value.get_caller_identity.side_effect = ClientError(
        {"Error": {"Code": code, "Message": "The security token included in the request is invalid"}},
        "GetCallerIdentity")
    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=session), \
            patch("kosty.core.engine.ScanEngine.run_service") as run_service:
        outcome = CliRunner().invoke(cli, ["--config-file", str(config), "acm", "audit"])
    assert outcome.exit_code == 3, outcome.output
    assert not run_service.called


def test_signature_mismatch_is_a_credentials_error():
    from kosty.core.exit_codes import exit_code_for_errors
    assert exit_code_for_errors(["aws-ec2-001 [us-east-1]: ClientError: An error occurred "
                                 "(SignatureDoesNotMatch) when calling DescribeInstances"]) == 3


# --------------------------------------------------------------------------
# 4. Test-suite isolation and packaging
# --------------------------------------------------------------------------

def test_suite_ignores_the_developer_aws_profile():
    """Bug: an exported AWS_PROFILE naming a profile absent from the AWS
    config made 639 tests fail (ProfileNotFound). Expected: the suite
    neutralises AWS_PROFILE / config files."""
    import boto3
    assert "AWS_PROFILE" not in os.environ and "AWS_DEFAULT_PROFILE" not in os.environ
    boto3.Session(region_name="us-east-1")  # no ProfileNotFound


def test_sdist_manifest_ships_what_the_tests_read():
    """Bug: the sdist could not run its own tests (scripts/, install.sh and the
    Dockerfile missing) and shipped 6 MB of screenshots."""
    lines = [line.split() for line in pathlib.Path(os.path.join(ROOT, "MANIFEST.in")).read_text(encoding="utf-8").splitlines(keepends=True)
             if line.strip() and not line.startswith("#")]
    included = {name for words in lines if words[0] == "include" for name in words[1:]}
    assert {"install.sh", "Dockerfile"} <= included
    assert ["recursive-include", "scripts", "*.py"] in lines
    assert ["recursive-include", ".github/workflows", "*.yml"] in lines
    assert ["prune", "dashboard/kosty-screenshot"] in lines


def test_dashboard_sri_hashes_are_well_formed():
    """The SRI test only checked the 'sha384-' prefix: a truncated hash passed."""
    import base64
    import re
    text = pathlib.Path(os.path.join(ROOT, "dashboard", "index.html")).read_text(encoding="utf-8")
    hashes = re.findall(r'integrity="sha384-([^"]+)"', text)
    assert hashes
    for value in hashes:
        assert len(base64.b64decode(value, validate=True)) == 48, value


def test_policy_checker_reports_calls_on_unresolved_parameters(tmp_path, monkeypatch):
    """Bug: a call on a client passed under a name never assigned from
    .client('x') anywhere (def _web(bucket_client, n):
    bucket_client.get_bucket_website(...)) was skipped silently, so the
    policy check passed with an undocumented action."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("check_iam_policy", os.path.join(ROOT, "scripts", "check_iam_policy.py"))
    checker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(checker)
    plugin = tmp_path / "check_x.py"
    plugin.write_text("def _web(bucket_client, name):\n    return bucket_client.get_bucket_website(Bucket=name)\n")
    monkeypatch.setattr(checker, "UNRESOLVED", [])
    checker.find_calls(services_dir=str(tmp_path), helpers_dir=None, core_dirs=())
    assert any("bucket_client.get_bucket_website" in line for line in checker.UNRESOLVED)


def test_per_service_commands_accept_output_all(tmp_path, monkeypatch):
    """Docs said every command accepts --output all; per-service commands
    rejected it on the command line (exit 2) while honouring `output: all`
    from kosty.yaml."""
    from kosty.cli import cli
    from kosty.core.models import ScanResult
    monkeypatch.chdir(tmp_path)
    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=MagicMock()), \
            patch("kosty.core.engine.ScanEngine.run_service", return_value=ScanResult()):
        outcome = CliRunner().invoke(cli, ["acm", "audit", "--output", "all"])
    assert outcome.exit_code == 0, outcome.output


# --------------------------------------------------------------------------
# 5. Dashboard data helpers (run with node)
# --------------------------------------------------------------------------

def _node(script):
    import json
    import shutil
    import subprocess
    if shutil.which("node") is None:
        pytest.skip("node not installed")
    text = pathlib.Path(os.path.join(ROOT, "dashboard", "index.html")).read_text(encoding="utf-8")
    start, end = text.index("// kosty:data-begin"), text.index("// kosty:data-end")
    out = subprocess.run(["node", "-e", text[start:end] + script], capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


def _finding(severity, service="EC2", resource="i-1", savings=0, kind="security", **extra):
    item = {"AccountId": ACCOUNT_ID, "Region": "us-east-1", "Service": service, "ResourceId": resource,
            "type": kind, "severity": severity, "monthly_savings": savings}
    item.update(extra)
    return item


def test_dashboard_info_severity_and_colours_by_label():
    """Bug: info (and unknown) severities were counted as Low, and the chart
    colours were picked by position: with no critical finding, High was
    drawn in critical red."""
    import json
    report = {"results": {ACCOUNT_ID: [_finding("high"), _finding("medium"), _finding("info"), _finding("low")]}}
    labels, colours, info, low = _node(f"""
    const data = {json.dumps(report)};
    const sev = getSeverityData(data, 'security');
    const stats = getStats(data, 'security');
    console.log(JSON.stringify([sev.labels, sev.colors, stats.infoIssues, stats.lowIssues]));
    """)
    assert labels == ["High", "Medium", "Low", "Info"]
    assert colours[0] == "#EA580C"        # High keeps its own colour
    assert (info, low) == (1, 1)


def test_dashboard_severity_filter_filters_the_findings_of_a_group():
    """Bug: the severity filter kept or dropped whole service groups: with
    Critical selected, a group with one critical finding still showed all 57."""
    import json
    report = {"results": {ACCOUNT_ID: [_finding("critical", resource="a"), _finding("low", resource="b"),
                                        _finding("low", resource="c")]}}
    counts = _node(f"""
    const data = {json.dumps(report)};
    const groups = filterGroups(getGroupedIssues(data, 'security'), {{severity: 'critical', service: 'all'}});
    console.log(JSON.stringify(groups.map(g => [g.service, g.count, g.items.length])));
    """)
    assert counts == [["ec2", 1, 1]]


def test_dashboard_reads_every_report_shape():
    """Bug: a per-service report (flat results list) showed as many "accounts
    scanned" as findings; a --profiles report (timestamp, not scan_timestamp)
    showed "Last scan: Unknown"; a string monthly_savings crashed the cost view."""
    import json
    flat = {"service": "ec2", "results": [_finding("high", resource=f"i-{i}") for i in range(5)]}
    profiles = {"timestamp": "2026-11-30T10:00:00+00:00", "results": {ACCOUNT_ID: {"ec2": {"audit": {
        "count": 1, "items": [_finding("high", kind="cost", savings="12.5")]}}}}}
    accounts, stamp, savings = _node(f"""
    const flat = {json.dumps(flat)};
    const profiles = {json.dumps(profiles)};
    console.log(JSON.stringify([accountCount(flat), scanTimestamp(profiles),
                                getItems(profiles, 'cost')[0].monthly_savings]));
    """)
    assert accounts == 1
    assert stamp == "2026-11-30T10:00:00+00:00"
    assert savings == 12.5
