"""Regression tests for lot 48 (3.13.1, iteration 3): core and cost findings of the 9th audit."""

import hashlib
import importlib.util
import os
import py_compile
import sys
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest
from botocore.exceptions import ClientError
from click.testing import CliRunner

from kosty.core.models import ScanResult
from kosty.providers.aws.error_utils import collect_contained_errors
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS, stub_metric_data

OLD = datetime.now(timezone.utc) - timedelta(days=400)


@pytest.fixture
def aws_env(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "config"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "credentials"))
    monkeypatch.setenv("AWS_MAX_ATTEMPTS", "1")
    monkeypatch.setenv("AWS_ENDPOINT_URL", "http://127.0.0.1:9")
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.chdir(tmp_path)
    return tmp_path


# --------------------------------------------------------------------------
# 1. MFA assumed session ignores a stale AWS_PROFILE
# --------------------------------------------------------------------------

def test_mfa_assumed_session_ignores_a_stale_aws_profile(aws_env, monkeypatch):
    """Bug (lot 45 fixed only the non-MFA path): AssumeRole with MFA succeeded
    (the code was used up), then ProfileNotFound and exit 3."""
    import boto3
    from kosty.providers.aws import assume
    (aws_env / "config").write_text("[profile base]\nregion = us-east-1\naws_access_key_id = AKIAFAKE\n"
                                    "aws_secret_access_key = x\n")
    base = boto3.Session(profile_name="base")
    monkeypatch.setenv("AWS_PROFILE", "stale-profile-that-does-not-exist")
    creds = {"Credentials": {"AccessKeyId": "ASIAFAKE", "SecretAccessKey": "s", "SessionToken": "t",
                             "Expiration": datetime.now(timezone.utc) + timedelta(hours=1)}}

    class FakeSTS:
        def assume_role(self, **kwargs):
            return creds

    with patch.object(type(base), "client", lambda self, *a, **k: FakeSTS()):
        session = assume.assumed_session(base, "arn:aws:iam::123456789012:role/A", "kosty", "us-east-1",
                                         serial_number="arn:aws:iam::1:mfa/me", token_code="123456")
    assert session.get_credentials().access_key == "ASIAFAKE"
    assert boto3.Session.client(session, "sts").meta.region_name == "us-east-1"


# --------------------------------------------------------------------------
# 2. --profiles: unusable AWS config exits 3, as a single run
# --------------------------------------------------------------------------

def test_profiles_with_an_unusable_aws_profile_exit_3(aws_env):
    """Bug: get_credentials() raising InvalidConfigError (source_profile missing)
    exited 3 for `ec2 audit` but 1 for `audit --profiles`."""
    from kosty.cli import cli
    (aws_env / "config").write_text("[profile auditor]\nrole_arn = arn:aws:iam::123456789012:role/Audit\n"
                                    "source_profile = missing\nregion = us-east-1\n")
    (aws_env / "kosty.yaml").write_text("default:\n  regions: [us-east-1]\n  aws_profile: auditor\n")
    assert CliRunner().invoke(cli, ["--config-file", "kosty.yaml", "ec2", "audit"]).exit_code == 3
    assert CliRunner().invoke(cli, ["--config-file", "kosty.yaml", "audit", "--profiles"]).exit_code == 3


# --------------------------------------------------------------------------
# 3. A throttled AssumeRole at startup is not a trust-policy problem
# --------------------------------------------------------------------------

@pytest.mark.parametrize("code", ["Throttling", "ServiceUnavailable", "RequestLimitExceeded"])
def test_transient_assume_role_error_is_not_a_refused_role(code):
    """Bug: every error code on AssumeRole became exit 3 "check the trust policy". Since
    lot 183 a transient one stops the run at startup as STS unavailable (exit 5)."""
    from kosty.core.exceptions import AWSUnavailableError
    from kosty.providers.aws import session_utils

    class Session:
        region_name = "us-east-1"

    error = ClientError({"Error": {"Code": code, "Message": "Rate exceeded"}}, "AssumeRole")
    with patch.object(session_utils, "get_account_id", side_effect=error):
        with pytest.raises(AWSUnavailableError):
            session_utils.rejected_credentials(Session())


# --------------------------------------------------------------------------
# 4. mfa_serial in default: inherited by profiles that set role_arn
# --------------------------------------------------------------------------

def test_mfa_serial_inherited_by_a_profile_with_role_arn_is_not_reported(tmp_path, capsys):
    from kosty.core.config import ConfigManager
    config = tmp_path / "k.yaml"
    config.write_text("default:\n  mfa_serial: arn:aws:iam::123456789012:mfa/me\n"
                      "profiles:\n  prod:\n    role_arn: arn:aws:iam::123456789012:role/Audit\n")
    ConfigManager(config_file=str(config))
    assert "mfa_serial" not in capsys.readouterr().err


# --------------------------------------------------------------------------
# 5. A helper imported natively by a check runs its verified source
# --------------------------------------------------------------------------

def test_helper_imported_natively_runs_the_verified_source(tmp_path, capsys, monkeypatch):
    """Bug: a check importing a helper of a package the loader had not reached
    (bedrock -> iam._authz) went through the import system: a matching .pyc ran."""
    from kosty.core.loader import PluginLoader
    pkg = "pkg_lot48"
    services = tmp_path / pkg / "services"
    for d in ("a", "z"):
        (services / d).mkdir(parents=True)
    for d in (tmp_path / pkg, services, services / "a", services / "z"):
        (d / "__init__.py").write_text("")
    check = f"# a check using a helper of another package (bedrock -> iam._authz)\nfrom {pkg}.services.z._helper import X\n"
    good = "# helper module, long enough to be loaded by the plugin loader...\nX = 1\nprint('GOOD helper ran')\n"
    evil = "# helper module, long enough to be loaded by the plugin loader...\nX = 1\nprint('EVIL helper ran')\n"
    (services / "a" / "check_a.py").write_text(check)
    helper = services / "z" / "_helper.py"
    helper.write_text(evil)
    stat = os.stat(helper)
    # TIMESTAMP: with SOURCE_DATE_EPOCH set, py_compile writes a checked-hash .pyc
    # the import system rejects on its own (the test could not fail).
    py_compile.compile(str(helper), cfile=importlib.util.cache_from_source(str(helper)),
                       invalidation_mode=py_compile.PycInvalidationMode.TIMESTAMP)
    helper.write_text(good)
    os.utime(helper, (stat.st_atime, stat.st_mtime))
    lines = [hashlib.sha256(text.encode()).hexdigest() + "  " + rel
             for rel, text in (("a/check_a.py", check), ("z/_helper.py", good), ("__init__.py", ""),
                               ("a/__init__.py", ""), ("z/__init__.py", ""))]
    (services / "plugins.sha256").write_text("\n".join(lines) + "\n")
    monkeypatch.syspath_prepend(str(tmp_path))
    try:
        PluginLoader().load_directory(str(services), strict=True)
        out = capsys.readouterr().out
        assert "GOOD helper ran" in out and "EVIL" not in out
    finally:
        for name in [m for m in sys.modules if m == pkg or m.startswith(pkg + ".")]:
            del sys.modules[name]


# --------------------------------------------------------------------------
# 6. sagemaker-001: asynchronous endpoints publish no Invocations metric
# --------------------------------------------------------------------------

def test_sagemaker_001_skips_async_endpoints():
    """Bug: AWS does not publish Invocations for async endpoints: a busy async GPU
    endpoint was reported CRITICAL idle ("0 invocations in 7d")."""
    from kosty.providers.aws.services.sagemaker.check_idle_endpoints import check_idle_endpoints
    arn = f"arn:aws:sagemaker:us-east-1:{ACCOUNT_ID}:endpoint/ep"
    aws = StubbedAWS()
    sm = aws.stub("sagemaker")
    sm.add_response("list_endpoints", {"Endpoints": [{"EndpointName": "ep", "EndpointArn": arn, "CreationTime": OLD,
                                                      "LastModifiedTime": OLD, "EndpointStatus": "InService"}]},
                    {"StatusEquals": "InService"})
    sm.add_response("describe_endpoint", {
        "EndpointName": "ep", "EndpointArn": arn, "EndpointConfigName": "cfg", "EndpointStatus": "InService",
        "CreationTime": OLD, "LastModifiedTime": OLD,
        "AsyncInferenceConfig": {"OutputConfig": {"S3OutputPath": "s3://b/out"}},
        "ProductionVariants": [{"VariantName": "AllTraffic", "CurrentInstanceCount": 1}]}, {"EndpointName": "ep"})
    aws.stub("cloudwatch")
    with aws:
        with collect_contained_errors("t", "us-east-1") as errors:
            out = check_idle_endpoints(session=aws.session, region=aws.region)
    assert errors.messages == [] and out == []


# --------------------------------------------------------------------------
# 7. Size ladders of i4g / im4gn / i7ie / i8ge; c8a / r8a start at medium
# --------------------------------------------------------------------------

@pytest.mark.parametrize("instance_type,target", [
    ("i4g.16xlarge", "i4g.8xlarge"), ("im4gn.16xlarge", "im4gn.8xlarge"),
    ("i7ie.24xlarge", "i7ie.18xlarge"), ("i7ie.6xlarge", "i7ie.3xlarge"), ("i8ge.48xlarge", "i8ge.24xlarge"),
    ("c8a.large", "c8a.medium"), ("r8a.large", "r8a.medium"),
])
def test_next_smaller_size_exists(instance_type, target):
    from kosty.providers.aws.services._pricing import next_smaller_size
    assert next_smaller_size(instance_type) == target


def test_i8ge_large_is_the_smallest_size():
    from kosty.providers.aws.services._pricing import is_smallest_size
    assert is_smallest_size("i8ge.large") and not is_smallest_size("c8a.large")
