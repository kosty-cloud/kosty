"""Regression tests for lot 62 (3.13.1, focused 15th audit): LOW regressions of lot 61."""

from unittest.mock import patch

from tests.test_regress_lot57_core import ROLE, _runner


def test_profiles_expired_sso_login_keeps_the_hint(tmp_path, monkeypatch):
    """Bug (lot 61): resolving credentials in the worker printed the raw botocore
    error: the `aws sso login` hint of the single run was lost."""
    from botocore.exceptions import SSOTokenLoadError
    from unittest.mock import MagicMock
    session = MagicMock()
    session.get_credentials.return_value.get_frozen_credentials.side_effect = SSOTokenLoadError(
        error_msg="Token for https://example.awsapps.com/start does not exist")
    runner = _runner(tmp_path, "profiles:\n  a:\n    regions: [us-east-1]\n")
    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=session):
        runner.run_parallel({}, max_parallel=1)
    error = runner.errors["a"]
    assert error["credentials"] is True and "aws sso login" in error["error"]


def test_profiles_refused_role_keeps_the_trust_policy_hint(tmp_path):
    from botocore.exceptions import ClientError
    from unittest.mock import MagicMock
    session = MagicMock()
    session.get_credentials.return_value.get_frozen_credentials.side_effect = ClientError(
        {"Error": {"Code": "AccessDenied", "Message": "no"}}, "AssumeRole")
    runner = _runner(tmp_path, "profiles:\n  a:\n    regions: [us-east-1]\n")
    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=session):
        runner.run_parallel({}, max_parallel=1)
    assert "trust policy" in runner.errors["a"]["error"]


def test_fallback_path_knows_the_principal_partition_account_and_path():
    """Bug (lot 61): on the fallback path (no snapshot) the partition was 'aws': a
    GovCloud user's Deny on its own user no longer counted."""
    from kosty.providers.aws.services.iam import _permissions
    from unittest.mock import MagicMock
    iam = MagicMock()
    allow = {"Effect": "Allow", "Action": "iam:PutUserPolicy",
             "Resource": "arn:aws-us-gov:iam::*:user/dev/${aws:username}"}
    deny = {"Effect": "Deny", "Action": "iam:PutUserPolicy",
            "Resource": "arn:aws-us-gov:iam::111111111111:user/dev/${aws:username}"}
    with patch.object(_permissions, "iter_items", side_effect=lambda client, op, key, **kw:
                      iter(["p"] if op == "list_user_policies" else [])):
        iam.get_user_policy.return_value = {"PolicyDocument": {"Statement": [allow, deny]}}
        perms = _permissions._get_actions(iam, "User", "alice", "arn:aws-us-gov:iam::111111111111:user/dev/alice")
    assert (perms.partition, perms.account, perms.user_path) == ("aws-us-gov", "111111111111", "/dev/")
    assert not perms.allows("iam:PutUserPolicy")
