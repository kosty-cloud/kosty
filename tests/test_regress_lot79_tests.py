"""Regression tests for lot 79 (3.13.1, 19th audit): isolation and test gaps."""

import os
import signal
from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError
from click.testing import CliRunner

from kosty.core.models import ScanResult
from kosty.providers.aws.error_utils import collect_contained_errors


# --------------------------------------------------------------------------
# 1. AWS_CREDENTIAL_FILE / AWS_LOGIN_CACHE_DIRECTORY are isolated; SIGINT usable
# --------------------------------------------------------------------------

@pytest.mark.parametrize("name", ["AWS_CREDENTIAL_FILE", "AWS_LOGIN_CACHE_DIRECTORY"])
def test_legacy_credentials_file_is_cleared(name):
    """Bug: with AWS_CREDENTIAL_FILE exported, the default chain found the
    developer's keys (658 DNS lookups of the real STS from one test)."""
    assert name not in os.environ


def test_sigint_is_not_ignored_in_the_suite():
    assert signal.getsignal(signal.SIGINT) != signal.SIG_IGN


# --------------------------------------------------------------------------
# 2. Surviving mutants
# --------------------------------------------------------------------------

def test_profiles_mfa_role_failure_prints_no_aborting_block(tmp_path, monkeypatch):
    """quiet_auth_errors in the main-thread preparation of an MFA profile."""
    from kosty.cli import cli
    monkeypatch.chdir(tmp_path)
    (tmp_path / "kosty.yaml").write_text(
        "profiles:\n" + "".join(f"  p{i}:\n    role_arn: arn:aws:iam::123456789012:role/A\n"
                                f"    mfa_serial: arn:aws:iam::123456789012:mfa/me\n    regions: [us-east-1]\n"
                                for i in range(2)))
    error = ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "AssumeRole")
    with patch("kosty.providers.aws.assume.assumed_session", side_effect=error), \
            patch("builtins.input", return_value="123456"):
        result = CliRunner().invoke(cli, ["--config-file", "kosty.yaml", "audit", "--profiles"])
    assert result.exit_code == 3 and "Aborting" not in result.output


def test_could_not_run_counts_checks_and_accounts_apart(capsys):
    from kosty.cli.utils import _output_findings
    errors = ["111111111111: account not scanned: AccessDenied", "222222222222: account not scanned: AccessDenied"]
    _output_findings([], "ec2", "console", None, errors=errors)
    out = capsys.readouterr().out
    assert "2 account(s) could not run" in out and "check(s)" not in out


def test_load_balancer_listener_error_is_recorded():
    from kosty.providers.aws.services.public_exposure import service as pe
    elb = MagicMock()
    elb.describe_listeners.side_effect = ClientError({"Error": {"Code": "Throttling", "Message": "x"}},
                                                     "DescribeListeners")
    session = MagicMock()
    session.client.return_value = elb
    lb = {"LoadBalancerName": "a", "LoadBalancerArn": "arn:aws:elasticloadbalancing:us-east-1:1:loadbalancer/app/a/x",
          "Scheme": "internet-facing", "Type": "application"}
    with patch.object(pe, "iter_items", return_value=iter([lb])), \
            patch.object(pe, "get_account_id", return_value="123456789012"), \
            patch.object(pe.PublicExposureService, "_get_waf_acl_resource_arns", return_value=set()):
        with collect_contained_errors("t", "us-east-1") as errors:
            [finding] = pe.PublicExposureService()._check_load_balancers(session, "us-east-1")
    assert "HTTPS unknown (listeners unreadable)" in finding["Issue"]   # 3.13.1 (lot 87): still listed
    assert any("Throttling" in m for m in errors.messages)


def test_s3_external_1_origin_is_the_bucket():
    from tests.test_regress_lot73_security_cost import _s3_rating
    finding = _s3_rating("missing", "logs.s3-external-1.amazonaws.com")
    assert "CloudFront" in finding["Details"]


@pytest.mark.parametrize("action", ["dynamodb:Query", "dynamodb:Scan", "codecommit:GetBlob"])
def test_each_data_read_is_sensitive(action):
    from kosty.providers.aws.services.iam.check_wildcard_policies import _wildcard_finding
    level, predicate = _wildcard_finding({"Statement": [{"Effect": "Allow", "Action": action, "Resource": "*"}]})
    assert level == "high" and "sensitive reads" in predicate
