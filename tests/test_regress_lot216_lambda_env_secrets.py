"""Lot 216 (3.14, axis C): hardcoded secrets in Lambda environment variables.

New check aws-lambda-006. Secrets in plaintext environment variables are visible
to anyone with lambda:GetFunctionConfiguration and in the console. To keep false
positives near zero this flags only *unambiguous secret material in the value*:
an AWS access key id (AKIA/ASIA + 16) or a PEM private-key header. It does not
guess from variable names (PASSWORD_MIN_LENGTH=8 is not a secret). The offending
variable names are reported, never their values. Flagged CRITICAL. No exact
CIS/FSBP control, so no compliance id.

Offline: botocore Stubber via StubbedAWS; no network.
"""

from kosty.core.models import Severity
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS

ARN = f"arn:aws:lambda:us-east-1:{ACCOUNT_ID}:function:api"
PEM = "-----BEGIN RSA PRIVATE KEY-----\nMIIExyz...\n-----END RSA PRIVATE KEY-----"


def _run(variables):
    from kosty.providers.aws.services.lambda_func.check_env_secrets import check_env_secrets
    aws = StubbedAWS()
    lam = aws.stub("lambda")
    lam.add_response("list_functions", {"Functions": [
        {"FunctionName": "api", "FunctionArn": ARN, "Runtime": "python3.12",
         "Environment": {"Variables": variables}}]}, {})
    with aws:
        return check_env_secrets(session=aws.session, region=aws.region)


def test_aws_access_key_in_env_is_flagged():
    findings = _run({"AWS_ACCESS_KEY_ID": "AKIAIOSFODNN7EXAMPLE", "REGION": "us-east-1"})
    assert len(findings) == 1
    f = findings[0]
    assert f.check_id == "aws-lambda-006"
    assert f.arn == ARN
    assert f.severity == Severity.CRITICAL
    # the offending variable NAME is named, the value is not leaked
    assert "AWS_ACCESS_KEY_ID" in f.issue
    assert "AKIAIOSFODNN7EXAMPLE" not in f.issue


def test_private_key_in_env_is_flagged():
    assert len(_run({"TLS_KEY": PEM})) == 1


def test_session_key_asia_is_flagged():
    assert len(_run({"TMP": "ASIAIOSFODNN7EXAMPLE"})) == 1


def test_ordinary_env_is_clean():
    assert _run({"LOG_LEVEL": "debug", "PASSWORD_MIN_LENGTH": "8",
                 "ENDPOINT": "https://api.example.com"}) == []


def test_no_environment_is_clean():
    from kosty.providers.aws.services.lambda_func.check_env_secrets import check_env_secrets
    aws = StubbedAWS()
    lam = aws.stub("lambda")
    lam.add_response("list_functions", {"Functions": [
        {"FunctionName": "api", "FunctionArn": ARN, "Runtime": "python3.12"}]}, {})
    with aws:
        assert check_env_secrets(session=aws.session, region=aws.region) == []


def test_not_mapped_to_any_framework():
    from kosty.core import _compliance_data as data
    assert "aws-lambda-006" not in data.COMPLIANCE_MAP
