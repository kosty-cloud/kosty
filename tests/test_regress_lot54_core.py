"""Regression tests for lot 54 (3.13.1, iteration 5): core findings of the 11th audit."""

import threading
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest
from botocore.exceptions import ClientError, ProxyConnectionError, ReadTimeoutError
from click.testing import CliRunner

from kosty.providers.aws.error_utils import collect_contained_errors
from tests.aws_stubs import StubbedAWS

ROLE = "arn:aws:iam::123456789012:role/Audit"
MFA = "arn:aws:iam::123456789012:mfa/me"
OLD = datetime.now(timezone.utc) - timedelta(days=400)


def _cli(tmp_path, monkeypatch, config, args):
    from kosty.cli import cli
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    (tmp_path / "kosty.yaml").write_text(config)
    return CliRunner().invoke(cli, ["--config-file", "kosty.yaml"] + args)


def _profiles(*blocks):
    return f"default:\n  role_arn: {ROLE}\n  regions: [us-east-1]\nprofiles:\n" + "".join(blocks)


# --------------------------------------------------------------------------
# 1. --profiles: each MFA code is used as soon as it is typed
# --------------------------------------------------------------------------

def test_profiles_assume_each_mfa_role_right_after_its_code(tmp_path, monkeypatch):
    """Bug (lot 51): every code was asked up front but used when the profile got a
    worker slot, after earlier profiles' scans: expired TOTP codes, AccessDenied."""
    events = []

    def ask(prompt=""):
        events.append(("prompt", threading.current_thread() is threading.main_thread()))
        return "123456"

    error = ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "AssumeRole")

    def assume(*args, **kwargs):
        events.append(("assume", kwargs.get("token_code"), threading.current_thread() is threading.main_thread()))
        raise error

    blocks = [f"  p{i}:\n    role_arn: {ROLE}\n    mfa_serial: {MFA}\n" for i in range(3)]
    with patch("kosty.providers.aws.assume.assumed_session", side_effect=assume), patch("builtins.input", ask):
        _cli(tmp_path, monkeypatch, _profiles(*blocks), ["audit", "--profiles", "--max-parallel-profiles", "1"])
    mfa = [e for e in events if e[0] == "prompt" or e[1] == "123456"]
    assert mfa == [("prompt", True), ("assume", "123456", True)] * 3, events


@pytest.mark.parametrize("answer", ["", EOFError])
def test_profiles_with_a_refused_mfa_code_fail_that_profile_only(tmp_path, monkeypatch, answer):
    """The --profiles half of "an empty MFA code is refused" was untested: dropping
    the re-raise sent AssumeRole with an exception as the code."""
    calls = []

    def ask(prompt=""):
        if answer is EOFError:
            raise EOFError
        return answer

    with patch("kosty.providers.aws.assume.assumed_session", side_effect=lambda *a, **k: calls.append(k) or
               (_ for _ in ()).throw(ClientError({"Error": {"Code": "AccessDenied", "Message": "x"}}, "AssumeRole"))), \
            patch("builtins.input", ask):
        result = _cli(tmp_path, monkeypatch, _profiles(f"  prod:\n    role_arn: {ROLE}\n    mfa_serial: {MFA}\n"),
                      ["audit", "--profiles"])
    assert result.exit_code == 3, result.output
    assert [k.get("token_code") for k in calls] == [None]   # only default assumed its role


def test_profiles_resolve_aws_config_mfa_in_the_main_thread(tmp_path, monkeypatch):
    """Bug: a ~/.aws/config profile with role_arn + mfa_serial made botocore prompt in
    the worker threads (Ctrl-C hung, prompts interleaved)."""
    config = tmp_path / "awsconfig"
    config.write_text("[profile src]\naws_access_key_id = AKIAFAKE\naws_secret_access_key = x\nregion = us-east-1\n"
                      f"[profile mfa]\nrole_arn = {ROLE}\nsource_profile = src\nmfa_serial = {MFA}\n"
                      "region = us-east-1\n")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "none"))
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    threads = []

    def prompt(self):
        # botocore asks the MFA code here (its prompter is bound at import time)
        threads.append(threading.current_thread() is threading.main_thread())
        raise KeyboardInterrupt   # the user presses Ctrl-C at botocore's prompt

    import botocore.credentials
    with patch.object(botocore.credentials.AssumeRoleCredentialFetcher, "_assume_role_kwargs", prompt):
        result = _cli(tmp_path, monkeypatch, "default:\n  regions: [us-east-1]\n  aws_profile: mfa\n",
                      ["audit", "--profiles"])
    assert threads == [True] and result.exit_code == 1


# --------------------------------------------------------------------------
# 2. Exit codes: 5 over 1; proxy down; STS read timeout; printed once
# --------------------------------------------------------------------------

def test_unavailable_profile_wins_over_a_general_error():
    from click import Context, Command
    from kosty.cli.utils import exit_with_status
    ctx = Context(Command("x"))
    with pytest.raises(Exception) as raised:
        exit_with_status(ctx, ["aws-ec2-001 [us-east-1]: boom KeyError"], plugin_errors=["p1"],
                         unavailable_failed=True)
    assert getattr(raised.value, "exit_code", None) == 5


@pytest.mark.parametrize("error", [
    ProxyConnectionError(proxy_url="http://127.0.0.1:9", error="refused"),
    ReadTimeoutError(endpoint_url="https://sts.us-east-1.amazonaws.com"),
])
def test_role_arn_with_proxy_down_or_read_timeout_exits_5(tmp_path, monkeypatch, error):
    with patch("kosty.providers.aws.assume.assumed_session", side_effect=error):
        result = _cli(tmp_path, monkeypatch, f"default:\n  role_arn: {ROLE}\n  regions: [us-east-1]\n",
                      ["ec2", "audit"])
    assert result.exit_code == 5, result.output
    assert result.output.count("STS") == 1   # said once (printed flag)


def test_a_check_failing_on_a_proxy_error_counts_as_unavailable():
    from kosty.core.exit_codes import exit_code_for_errors
    assert exit_code_for_errors(["aws-ec2-001 [us-east-1]: ProxyConnectionError: Failed to connect to proxy"]) == 5


# --------------------------------------------------------------------------
# 3. sagemaker-001 reads InstancePools types
# --------------------------------------------------------------------------

def test_sagemaker_001_names_instance_pool_types():
    """The sagemaker-001 half of the InstancePools fix was untested."""
    import botocore.session
    if "InstancePools" not in botocore.session.get_session().get_service_model("sagemaker") \
            .shape_for("ProductionVariant").members:
        pytest.skip("botocore too old for InstancePools")
    from kosty.providers.aws.services.sagemaker.check_idle_endpoints import check_idle_endpoints
    from tests.aws_stubs import ACCOUNT_ID, stub_metric_data
    arn = f"arn:aws:sagemaker:us-east-1:{ACCOUNT_ID}:endpoint/ep"
    aws = StubbedAWS()
    sm = aws.stub("sagemaker")
    sm.add_response("list_endpoints", {"Endpoints": [{"EndpointName": "ep", "EndpointArn": arn, "CreationTime": OLD,
                                                      "LastModifiedTime": OLD, "EndpointStatus": "InService"}]},
                    {"StatusEquals": "InService"})
    sm.add_response("describe_endpoint", {
        "EndpointName": "ep", "EndpointArn": arn, "EndpointConfigName": "cfg", "EndpointStatus": "InService",
        "CreationTime": OLD, "LastModifiedTime": OLD,
        "ProductionVariants": [{"VariantName": "AllTraffic", "CurrentInstanceCount": 1}]}, {"EndpointName": "ep"})
    stub_metric_data(aws.stub("cloudwatch"), [("AWS/SageMaker", "Invocations", [
        {"Name": "EndpointName", "Value": "ep"}, {"Name": "VariantName", "Value": "AllTraffic"}])], [[]], 86400, "Sum")
    sm.add_response("describe_endpoint_config", {
        "EndpointConfigName": "cfg", "EndpointConfigArn": f"arn:aws:sagemaker:us-east-1:{ACCOUNT_ID}:endpoint-config/cfg",
        "CreationTime": OLD, "ProductionVariants": [{
            "VariantName": "AllTraffic", "ModelName": "m", "InitialInstanceCount": 1,
            "InstancePools": [{"InstanceType": "ml.g5.12xlarge", "Priority": 1}]}]}, {"EndpointConfigName": "cfg"})
    with aws:
        with collect_contained_errors("t", "us-east-1") as errors:
            [finding] = check_idle_endpoints(session=aws.session, region=aws.region)
    assert errors.messages == []
    assert finding.details["instance_types"] == ["ml.g5.12xlarge"] and "unknown" not in finding.issue


# --------------------------------------------------------------------------
# 4. `python -m kosty.cli --help` names the program kosty
# --------------------------------------------------------------------------

def test_module_entry_point_names_the_program_kosty():
    import os
    import subprocess
    import sys
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    out = subprocess.run([sys.executable, "-m", "kosty.cli", "--help"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60,
                         cwd=root, env=dict(os.environ, PYTHONPATH=root))
    assert out.stdout.startswith("Usage: kosty "), out.stdout[:80]
