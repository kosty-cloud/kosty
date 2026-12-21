"""Regression tests (lot 9): high-severity bugs found by the second audit.

Offline: Stubber / MagicMock / CliRunner, no AWS call.
"""

import json
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from botocore.exceptions import ClientError
from click.testing import CliRunner

from kosty.core.models import Finding, FindingType, ScanResult, Severity
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS

NOW = datetime.now(timezone.utc)


def _denied(op="ListDomainNames"):
    return ClientError({"Error": {"Code": "AccessDenied", "Message": "nope"}}, op)


# --------------------------------------------------------------------------
# 9.1 public exposure sections are isolated
# --------------------------------------------------------------------------

def test_one_denied_section_keeps_the_other_sections(clean_registry):
    """Bug: a permission error in any of the 15 sections was re-raised out of
    audit(), discarding everything the other sections had found."""
    import importlib
    from kosty.core.engine import ScanEngine
    from kosty.providers.aws.services.public_exposure import service as svc
    importlib.import_module("kosty.providers.aws.services.public_exposure.check_public_exposure")
    alb = {"AccountId": ACCOUNT_ID, "Region": "us-east-1", "Service": "PublicExposure",
           "ResourceId": "web-alb", "ResourceType": "ALB", "Issue": "x", "type": "security",
           "severity": "high", "Protections": []}
    sections = [name for name in dir(svc.PublicExposureService) if name.startswith("_check_")]
    patches = [patch.object(svc.PublicExposureService, name, return_value=[]) for name in sections]
    for p in patches:
        p.start()
    try:
        with patch.object(svc.PublicExposureService, "_check_load_balancers", return_value=[alb]), \
                patch.object(svc.PublicExposureService, "_check_opensearch", side_effect=_denied()):
            result = ScanEngine(max_workers=1).run_service(MagicMock(), ["us-east-1"], check_id="aws-exposure-001")
    finally:
        for p in patches:
            p.stop()
    assert [f.resource_id for f in result.findings] == ["web-alb"]
    assert any("AccessDenied" in e for e in result.errors)


# --------------------------------------------------------------------------
# 9.2 SNS / SQS public policies
# --------------------------------------------------------------------------

DEFAULT_SNS_STATEMENT = {"Sid": "__default_statement_ID", "Effect": "Allow", "Principal": {"AWS": "*"},
                         "Action": ["SNS:Publish"], "Resource": "arn:aws:sns:us-east-1:1:t",
                         "Condition": {"StringEquals": {"AWS:SourceOwner": ACCOUNT_ID}}}
OPEN_STATEMENT = {"Effect": "Allow", "Principal": "*", "Action": "SNS:Subscribe", "Resource": "*"}


@pytest.mark.parametrize("policy,public", [
    ({"Statement": [DEFAULT_SNS_STATEMENT]}, False),
    ({"Statement": [DEFAULT_SNS_STATEMENT, OPEN_STATEMENT]}, True),
    ({"Statement": OPEN_STATEMENT}, True),  # single object, not a list
    ({"Statement": [dict(OPEN_STATEMENT, Condition={"Bool": {"aws:SecureTransport": "true"}})]}, True),
])
def test_sns_public_topic_detection(policy, public):
    """Bug: the loop stopped at the first wildcard statement — on every topic AWS's
    own default statement (restricted by AWS:SourceOwner) — so a later open
    statement was never seen; any Condition at all counted as private."""
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    aws = StubbedAWS()
    sns = aws.stub("sns")
    arn = f"arn:aws:sns:us-east-1:{ACCOUNT_ID}:topic1"
    sns.add_response("list_topics", {"Topics": [{"TopicArn": arn}]})
    sns.add_response("get_topic_attributes", {"Attributes": {"Policy": json.dumps(policy)}}, {"TopicArn": arn})
    with aws:
        results = PublicExposureService()._check_sns_public(aws.session, aws.region)
    assert bool(results) is public


def test_sqs_public_queue_detection_scans_every_statement():
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    aws = StubbedAWS()
    sqs = aws.stub("sqs")
    url = f"https://sqs.us-east-1.amazonaws.com/{ACCOUNT_ID}/q1"
    sqs.add_response("list_queues", {"QueueUrls": [url]}, {"MaxResults": 1000})
    policy = {"Statement": [dict(DEFAULT_SNS_STATEMENT, Action="sqs:SendMessage"),
                            dict(OPEN_STATEMENT, Action="sqs:ReceiveMessage")]}
    sqs.add_response("get_queue_attributes", {"Attributes": {"Policy": json.dumps(policy)}},
                     {"QueueUrl": url, "AttributeNames": ["Policy"]})
    with aws:
        assert len(PublicExposureService()._check_sqs_public(aws.session, aws.region)) == 1


# --------------------------------------------------------------------------
# 9.3 save failures
# --------------------------------------------------------------------------

def _finding():
    return Finding(check_id="c", service="EC2", resource_id="i-1", region="us-east-1", account_id=ACCOUNT_ID,
                   issue="x", severity=Severity.LOW, finding_type=FindingType.COST)


@pytest.mark.parametrize("error", [
    ClientError({"Error": {"Code": "NoSuchBucket", "Message": "m"}}, "PutObject"),
    PermissionError("read-only directory"),
    TimeoutError("share"),
])
def test_save_failure_is_reported_not_a_traceback(error, tmp_path, monkeypatch):
    """Bug: only SaveLocationError was caught; an S3 ClientError or a local
    PermissionError crashed the command with a traceback after the whole scan."""
    from kosty.cli import cli
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=MagicMock()), \
            patch("kosty.cli.utils._run_scan", return_value=ScanResult(findings=[_finding()])), \
            patch("kosty.cli.utils._persist_report", side_effect=error):
        outcome = CliRunner().invoke(cli, ["ec2", "audit", "--output", "json"])
    assert outcome.exit_code == 1
    assert not isinstance(outcome.exception, (ClientError, OSError))
    assert "not saved" in outcome.output


def test_full_audit_s3_save_failure_exits_1(tmp_path, monkeypatch):
    from kosty.cli import cli
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    scanner = MagicMock()
    scanner.errors = []
    scanner.loader_errors = []

    async def scan():
        reporter = MagicMock()
        reporter.results = {}
        reporter.generate_summary_report.return_value = "s"
        reporter.save_json_report.side_effect = ClientError({"Error": {"Code": "AccessDenied", "Message": "m"}},
                                                            "PutObject")
        return reporter

    scanner.run_comprehensive_scan.side_effect = scan
    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=MagicMock()), \
            patch("kosty.core.engine_scanner.EngineScanner", return_value=scanner), \
            patch("kosty.core.storage.StorageManager.validate_save_location", AsyncMock(return_value=True)):
        outcome = CliRunner().invoke(cli, ["audit", "--output", "json", "--save-to", "s3://b/p"])
    assert outcome.exit_code in (1, 4)
    assert not isinstance(outcome.exception, ClientError)


def test_service_command_validates_save_location_before_scanning(tmp_path, monkeypatch):
    """Bug: service commands only discovered an unusable --save-to after the scan."""
    from kosty.cli import cli
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=MagicMock()), \
            patch("kosty.cli.utils._run_scan") as scan:
        outcome = CliRunner().invoke(cli, ["ec2", "audit", "--output", "json", "--save-to", "/etc/kosty-out/"])
    assert outcome.exit_code == 1
    scan.assert_not_called()


# --------------------------------------------------------------------------
# 9.4 explicit file name + several formats
# --------------------------------------------------------------------------

def test_explicit_report_file_is_not_overwritten_by_the_csv(tmp_path, monkeypatch):
    """Bug: `--output all --save-to out/report.json` wrote the JSON and then the
    CSV to the same out/report.json."""
    import asyncio
    from kosty.core.storage import StorageManager
    monkeypatch.chdir(tmp_path)
    json_path = asyncio.run(StorageManager().save_file('{"a": 1}', "kosty_x.json", "out/report.json", "json"))
    csv_path = asyncio.run(StorageManager().save_file("a,b\r\n", "kosty_x.csv", "out/report.json", "csv"))
    assert json_path.endswith("report.json") and csv_path.endswith("report.csv")
    assert (tmp_path / "out" / "report.json").read_text(encoding="utf-8") == '{"a": 1}'
    assert (tmp_path / "out" / "report.csv").read_bytes() == b"a,b\r\n"


# --------------------------------------------------------------------------
# 9.5 S3 save uses the scan session
# --------------------------------------------------------------------------

def test_s3_save_uses_the_scan_session():
    """Bug: StorageManager built boto3.client('s3') from ambient credentials, not
    the role_arn / aws_profile session of the scan."""
    import asyncio
    from kosty.core.storage import StorageManager
    session = MagicMock()
    path = asyncio.run(StorageManager(session=session).save_file("{}", "r.json", "s3://bucket/prefix", "json"))
    assert path == "s3://bucket/prefix/r.json"
    session.client.assert_called_with("s3")
    session.client.return_value.put_object.assert_called_once()


def test_service_command_passes_its_session_to_the_s3_save(tmp_path, monkeypatch):
    from kosty.cli import cli
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    session = MagicMock()
    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=session), \
            patch("kosty.cli.utils._run_scan", return_value=ScanResult(findings=[_finding()])):
        outcome = CliRunner().invoke(cli, ["ec2", "audit", "--output", "json", "--save-to", "s3://bucket/p"])
    assert outcome.exit_code == 0, outcome.output
    assert session.client.return_value.put_object.called


# --------------------------------------------------------------------------
# 9.6 a single-object Statement is still a policy
# --------------------------------------------------------------------------

def test_statements_helper():
    from kosty.providers.aws.policy_utils import statements
    stmt = {"Effect": "Allow", "Action": "*", "Resource": "*"}
    assert statements({"Statement": stmt}) == [stmt]
    assert statements(json.dumps({"Statement": [stmt]})) == [stmt]
    assert statements({}) == [] and statements(None) == []


def _policy_version(doc):
    return {"PolicyVersion": {"Document": json.dumps(doc), "VersionId": "v1", "IsDefaultVersion": True}}


@pytest.mark.parametrize("check_name,action", [
    ("check_passrole_permissions", "iam:PassRole"),
    ("check_wildcard_assume_role", "sts:AssumeRole"),
])
def test_iam_escalation_policies_read_single_statement(check_name, action):
    """Bug: `for stmt in doc.get('Statement', [])` iterated the keys of a single
    statement object and the policy was skipped (no CRITICAL finding)."""
    from kosty.providers.aws.services.iam import check_escalation_policies as mod
    check = getattr(mod, check_name)
    aws = StubbedAWS().no_iam_authorization_details()  # per-resource path
    iam = aws.stub("iam")
    arn = f"arn:aws:iam::{ACCOUNT_ID}:policy/p"
    # no user, group or role holds an inline policy: the managed policy alone grants it
    iam.add_response("list_users", {"Users": []})
    iam.add_response("list_groups", {"Groups": []})
    iam.add_response("list_roles", {"Roles": []})
    iam.add_response("list_policies", {"Policies": [{"PolicyName": "p", "Arn": arn, "DefaultVersionId": "v1"}]},
                     {"Scope": "Local", "OnlyAttached": True})  # unattached policies grant nothing (lot 21)
    iam.add_response("get_policy_version",
                     _policy_version({"Statement": {"Effect": "Allow", "Action": action, "Resource": "*"}}),
                     {"PolicyArn": arn, "VersionId": "v1"})
    with aws:
        assert len(check(session=aws.session, region=aws.region)) == 1


def test_s3_wildcard_policy_reads_single_statement():
    from kosty.providers.aws.services.s3.check_wildcard_policy import check_wildcard_policy
    aws = StubbedAWS()
    s3 = aws.stub("s3")
    s3.add_response("list_buckets", {"Buckets": [{"Name": "b1", "CreationDate": NOW}]})
    s3.add_response("get_bucket_policy", {"Policy": json.dumps({"Statement": {
        "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b1/*"}})},
        {"Bucket": "b1"})
    s3.add_client_error("get_public_access_block", "NoSuchPublicAccessBlockConfiguration",   # no bucket BPA
                        expected_params={"Bucket": "b1"})
    s3.add_response("get_bucket_location", {"LocationConstraint": "eu-west-1"}, {"Bucket": "b1"})
    aws.no_account_public_access_block()
    with aws:
        assert len(check_wildcard_policy(session=aws.session, region=aws.region)) == 1
