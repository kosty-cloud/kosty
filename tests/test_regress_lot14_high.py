"""Regression tests (lot 14): high-severity findings of the third audit (3.9.0).

- one denied resource no longer discards what the check already found;
- resource policies: condition operators and values, NotPrincipal;
- AWS-managed policies count for privilege escalation;
- Ctrl-C stops `kosty audit` (single account and organization);
- package __init__.py files are covered by the plugin integrity check.
"""

import pathlib
import hashlib
import json
import os
import signal
import subprocess
import sys
import time
from urllib.parse import quote

import pytest
from botocore.credentials import Credentials

from tests.aws_stubs import ACCOUNT_ID, StubbedAWS

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _engine_run(aws, check_id):
    from kosty.core.engine import ScanEngine
    from kosty.core.loader import PluginLoader
    from kosty.core.registry import registry
    if registry.get_check(check_id) is None:
        PluginLoader().load_directory(os.path.join(ROOT, 'kosty', 'providers', 'aws', 'services'))
    return ScanEngine(max_workers=1).run_service(aws.session, ['us-east-1'], check_id=check_id)


def _denied(stub, operation, **params):
    stub.add_client_error(operation, "AccessDenied", "denied", 403, expected_params=params or None)


# --------------------------------------------------------------------------
# 1. A denied resource must not discard the check's other findings
# --------------------------------------------------------------------------

_PUBLIC_POLICY = json.dumps({"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
                                            "Resource": "arn:aws:s3:::a/*"}]})


def test_denied_bucket_keeps_the_public_one():
    """Bug: AccessDenied on one bucket (a bucket policy denying the scanner, a
    common lock-down) was re-raised, and the engine dropped every finding the
    check had collected: s3-009 reported nothing.
    Expected: bucket 'a' is reported, the denial is recorded (exit code 4)."""
    from kosty.core.exit_codes import exit_code_for_errors
    aws = StubbedAWS()
    aws.stub("s3control").add_client_error("get_public_access_block", "NoSuchPublicAccessBlockConfiguration",
                                           "none", 404)
    s3 = aws.stub("s3")
    s3.add_response("list_buckets", {"Buckets": [{"Name": "a"}, {"Name": "b"}]})
    s3.add_response("get_bucket_policy", {"Policy": _PUBLIC_POLICY}, {"Bucket": "a"})
    s3.add_client_error("get_public_access_block", "NoSuchPublicAccessBlockConfiguration", "none", 404,
                        expected_params={"Bucket": "a"})
    s3.add_response("get_bucket_location", {"LocationConstraint": "eu-west-3"}, {"Bucket": "a"})
    _denied(s3, "get_bucket_policy", Bucket="b")
    with aws:
        result = _engine_run(aws, "aws-s3-009")
    assert [f.resource_id for f in result.findings] == ["a"]
    assert any("AccessDenied" in e for e in result.errors)
    assert exit_code_for_errors(result.errors) == 4


def test_permission_error_is_recorded_not_raised_under_the_engine():
    from botocore.exceptions import ClientError
    from kosty.providers.aws.error_utils import collect_contained_errors, handle_check_error
    denied = ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "GetBucketPolicy")
    with collect_contained_errors("aws-s3-009", "us-east-1") as errors:
        handle_check_error(denied)  # no raise: the check goes on
    assert errors.messages and "AccessDenied" in errors.messages[0]
    with pytest.raises(ClientError):  # called directly (no engine): raised as before
        handle_check_error(denied)


def test_credential_errors_still_stop_the_check():
    """Expired credentials fail every later call: the check stops (exit 3)."""
    from botocore.exceptions import ClientError
    from kosty.providers.aws.error_utils import collect_contained_errors, handle_check_error
    expired = ClientError({"Error": {"Code": "ExpiredToken", "Message": "expired"}}, "ListBuckets")
    with collect_contained_errors("aws-s3-009", "us-east-1"), pytest.raises(ClientError):
        handle_check_error(expired)


# --------------------------------------------------------------------------
# 2-3. Resource policies: operators, values, NotPrincipal
# --------------------------------------------------------------------------

def _stmt(condition=None, **extra):
    statement = {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "*"}
    statement.update(extra)
    if condition is not None:
        statement["Condition"] = condition
    return statement


PUBLIC_CONDITIONS = {
    "StringNotEquals org": {"StringNotEquals": {"aws:PrincipalOrgID": "o-123"}},
    "StringLike arn *": {"StringLike": {"aws:PrincipalArn": "*"}},
    "IpAddress 0.0.0.0/0": {"IpAddress": {"aws:SourceIp": "0.0.0.0/0"}},
    "IpAddress ::/0": {"IpAddress": {"aws:SourceIp": ["::/0"]}},
    "Null vpce": {"Null": {"aws:SourceVpce": "true"}},
    "ArnLike *": {"ArnLike": {"aws:SourceArn": "*"}},
    "IfExists": {"StringEqualsIfExists": {"aws:SourceVpce": "vpce-1"}},
    "ForAllValues": {"ForAllValues:StringEquals": {"aws:PrincipalOrgPaths": ["o-1/r-1/ou-1/"]}},
    "NotIpAddress": {"NotIpAddress": {"aws:SourceIp": "10.0.0.0/8"}},
    "unrelated key": {"Bool": {"aws:SecureTransport": "true"}},
}

RESTRICTED_CONDITIONS = {
    "StringEquals org": {"StringEquals": {"aws:PrincipalOrgID": "o-123"}},
    "StringEquals vpce": {"StringEquals": {"aws:sourcevpce": "vpce-1"}},
    "IpAddress private": {"IpAddress": {"aws:SourceIp": ["10.0.0.0/8", "192.168.0.0/16"]}},
    "ArnLike bucket": {"ArnLike": {"aws:SourceArn": "arn:aws:s3:::bucket/*"}},
    "SNS owner": {"StringEquals": {"AWS:SourceOwner": "123456789012"}},
    "ForAnyValue": {"ForAnyValue:StringEquals": {"aws:PrincipalOrgPaths": ["o-1/r-1/ou-1/"]}},
    "StringEquals literal *": {"StringEquals": {"aws:PrincipalAccount": "*"}},
    "one restricting key among others": {"StringNotEquals": {"aws:SourceVpce": "vpce-2"},
                                         "StringEquals": {"aws:SourceAccount": "123456789012"}},
}


@pytest.mark.parametrize("name", sorted(PUBLIC_CONDITIONS))
def test_conditions_that_do_not_restrict_the_caller(name):
    """Bug: restricts_caller only looked for the condition key, so
    StringNotEquals OrgID, StringLike '*', IpAddress 0.0.0.0/0, Null ... made
    a public statement look private (s3-009, lambda-002, SNS/SQS exposure,
    iam-012, bedrock-010, apigateway-010). Expected: public."""
    from kosty.providers.aws.policy_utils import is_public_statement
    assert is_public_statement(_stmt(PUBLIC_CONDITIONS[name]))


@pytest.mark.parametrize("name", sorted(RESTRICTED_CONDITIONS))
def test_conditions_that_restrict_the_caller(name):
    from kosty.providers.aws.policy_utils import is_public_statement
    assert not is_public_statement(_stmt(RESTRICTED_CONDITIONS[name]))


def test_allow_with_not_principal_is_public():
    """Bug: Allow + NotPrincipal (everyone except one principal) was never
    public. Expected: public unless a condition restricts the caller; Deny +
    NotPrincipal grants nothing."""
    from kosty.providers.aws.policy_utils import is_public_statement
    base = {"Effect": "Allow", "NotPrincipal": {"AWS": f"arn:aws:iam::{ACCOUNT_ID}:root"},
            "Action": "s3:*", "Resource": "*"}
    assert is_public_statement(base)
    assert not is_public_statement(dict(base, Effect="Deny"))
    assert not is_public_statement(dict(base, Condition={"StringEquals": {"aws:PrincipalOrgID": "o-1"}}))


# --------------------------------------------------------------------------
# 4. AWS-managed policies in privilege escalation
# --------------------------------------------------------------------------

IAM_FULL = "arn:aws:iam::aws:policy/IAMFullAccess"
_IAM_STAR = quote(json.dumps({"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Action": ["iam:*", "organizations:DescribeAccount"], "Resource": "*"}]}))


def _gaad(user="bob"):
    return {"UserDetailList": [{"UserName": user, "UserId": "AIDABOB0000000000001", "Path": "/",
                                "Arn": f"arn:aws:iam::{ACCOUNT_ID}:user/{user}", "CreateDate": "2020-01-01T00:00:00Z",
                                "GroupList": [], "UserPolicyList": [],
                                "AttachedManagedPolicies": [{"PolicyName": "IAMFullAccess", "PolicyArn": IAM_FULL}]}],
            "GroupDetailList": [], "RoleDetailList": [], "Policies": [], "IsTruncated": False}


def _aws_managed_answers(iam):
    iam.add_response("get_policy", {"Policy": {"PolicyName": "IAMFullAccess", "Arn": IAM_FULL,
                                               "DefaultVersionId": "v3"}}, {"PolicyArn": IAM_FULL})
    iam.add_response("get_policy_version", {"PolicyVersion": {"Document": _IAM_STAR, "VersionId": "v3",
                                                              "IsDefaultVersion": True}},
                     {"PolicyArn": IAM_FULL, "VersionId": "v3"})


def _account(key, account_id=ACCOUNT_ID):
    aws = StubbedAWS(account_id=account_id)
    aws.session.get_credentials.return_value = Credentials(key, "secret")
    return aws


def test_user_with_only_iam_full_access_can_escalate():
    """Bug: AWS-managed policies other than AdministratorAccess were skipped,
    so a user holding only IAMFullAccess (the textbook escalation path) had no
    iam-018 finding. Expected: escalation findings; the policy document is read
    once and shared by every account of the scan."""
    from kosty.providers.aws.services.iam.check_privilege_escalation import check_privilege_escalation
    first = _account("AKIAFIRST")
    iam = first.stub("iam")
    iam.add_response("get_account_authorization_details", _gaad(),
                     {"Filter": ["User", "Role", "Group", "LocalManagedPolicy"]})
    _aws_managed_answers(iam)
    with first:
        findings = check_privilege_escalation(session=first.session, region=first.region)
    assert findings and {f.resource_id for f in findings} == {"bob"}
    assert any("PutUserPolicy" in f.issue or "AttachUserPolicy" in f.issue for f in findings)

    second = _account("AKIASECOND", "222222222222")
    second.stub("iam").add_response("get_account_authorization_details", _gaad("alice"),
                                    {"Filter": ["User", "Role", "Group", "LocalManagedPolicy"]})
    with second:  # no GetPolicy / GetPolicyVersion queued: the cached document is used
        assert {f.resource_id for f in check_privilege_escalation(session=second.session,
                                                                  region=second.region)} == {"alice"}


def test_aws_managed_policy_read_on_the_per_resource_path():
    """Same without GetAccountAuthorizationDetails (denied): per-user calls."""
    from kosty.providers.aws.services.iam.check_privilege_escalation import check_privilege_escalation
    aws = _account("AKIAFALLBACK")
    iam = aws.stub("iam")
    _denied(iam, "get_account_authorization_details")
    iam.add_response("list_users", {"Users": [{"UserName": "bob", "UserId": "AIDABOB0000000000001", "Path": "/",
                                               "Arn": f"arn:aws:iam::{ACCOUNT_ID}:user/bob",
                                               "CreateDate": "2020-01-01T00:00:00Z"}]})
    iam.add_response("list_roles", {"Roles": []})
    iam.add_response("list_user_policies", {"PolicyNames": []}, {"UserName": "bob"})
    iam.add_response("list_attached_user_policies", {"AttachedPolicies": [
        {"PolicyName": "IAMFullAccess", "PolicyArn": IAM_FULL}]}, {"UserName": "bob"})
    _aws_managed_answers(iam)
    iam.add_response("list_groups_for_user", {"Groups": []}, {"UserName": "bob"})
    iam.add_response("get_user", {"User": {"UserName": "bob", "UserId": "AIDABOB0000000000001", "Path": "/",   # lot 179
                                           "Arn": f"arn:aws:iam::{ACCOUNT_ID}:user/bob",
                                           "CreateDate": "2020-01-01T00:00:00Z"}}, {"UserName": "bob"})
    with aws:
        findings = check_privilege_escalation(session=aws.session, region=aws.region)
    assert {f.resource_id for f in findings} == {"bob"}


# --------------------------------------------------------------------------
# 5. Ctrl-C stops the scan
# --------------------------------------------------------------------------

@pytest.mark.skipif(sys.platform == "win32", reason="POSIX signals")
@pytest.mark.parametrize("mode", ["audit", "org", "service"])
def test_sigint_stops_the_scan(mode):
    """Bug: in `kosty audit` the engine runs in an asyncio executor thread; the
    KeyboardInterrupt hit the main thread, the queued checks were never
    cancelled and the process only stopped once the whole scan had run
    (3.9.0's "Ctrl-C cancels" was only true for per-service commands).
    Expected: the process exits within a few seconds of SIGINT (scan: ~10 s)."""
    proc = subprocess.Popen([sys.executable, os.path.join(ROOT, "tests", "_sigint_scan.py"), mode],
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, cwd=ROOT)
    assert proc.stderr.readline().strip() == b"started"
    time.sleep(1.0)
    # Still scanning: a crash before the signal would otherwise pass as "stopped".
    assert proc.poll() is None, f"{mode}: the scan ended before SIGINT: {proc.stderr.read()[-500:]}"
    sent = time.monotonic()
    proc.send_signal(signal.SIGINT)
    try:
        proc.wait(timeout=10)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        proc.stderr.close()
    # ~9 s of scan remain after SIGINT; 4 s leaves room for a loaded machine
    assert time.monotonic() - sent < 4.0, f"{mode}: still running {time.monotonic() - sent:.1f}s after SIGINT"
    assert proc.returncode != 0


# --------------------------------------------------------------------------
# 6. Package __init__.py files are covered by the integrity check
# --------------------------------------------------------------------------

def _plugin_dir(tmp_path, init_source="", tamper=False):
    root = tmp_path / "plugins"
    pkg = root / "lot14pkg"
    pkg.mkdir(parents=True)
    init = pkg / "__init__.py"
    init.write_text(init_source)
    check = pkg / "check_lot14.py"
    check.write_text(
        "from kosty.core.registry import register_check\n"
        "from kosty.core.models import FindingType\n\n"
        "@register_check(check_id='lot14-init', service='Test', provider='aws',\n"
        "                finding_type=FindingType.COST, description='x')\n"
        "def lot14(session, region, **kwargs):\n    return []\n")
    lines = [f"{hashlib.sha256(p.read_bytes()).hexdigest()}  lot14pkg/{p.name}" for p in (init, check)]
    (root / "plugins.sha256").write_text("\n".join(lines) + "\n")
    if tamper:
        init.write_text(init_source + "\nimport os  # injected\n")
    return root


def test_tampered_package_init_refuses_its_plugins(tmp_path, clean_registry):
    """Bug: the manifest and the loader skipped every __*.py file, although
    Python runs a package's __init__.py as soon as one of its plugins imports a
    sibling: a modified services/iam/__init__.py executed silently, even in
    strict mode. Expected: integrity error, the package's plugins refused."""
    from kosty.core.loader import PluginLoader
    from kosty.core.registry import registry
    loader = PluginLoader()
    loader.load_directory(str(_plugin_dir(tmp_path, tamper=True)), strict=True)
    assert any("__init__.py" in e for e in loader.errors), loader.errors
    assert registry.get_check("lot14-init") is None


def test_untouched_package_init_loads(tmp_path, clean_registry):
    from kosty.core.loader import PluginLoader
    from kosty.core.registry import registry
    loader = PluginLoader()
    loader.load_directory(str(_plugin_dir(tmp_path)), strict=True)
    assert loader.errors == []
    assert registry.get_check("lot14-init") is not None


def test_manifest_lists_package_init_files():
    lines = pathlib.Path(os.path.join(ROOT, "kosty", "providers", "aws", "services", "plugins.sha256")).read_text(encoding="utf-8").split("\n")
    paths = {line.split(None, 1)[1] for line in lines if line.strip()}
    assert "__init__.py" in paths and "iam/__init__.py" in paths and "s3/__init__.py" in paths
