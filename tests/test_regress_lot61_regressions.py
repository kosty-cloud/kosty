"""Regression tests for lot 61 (3.13.1, focused 14th audit): regressions of lots 59 and 60."""

import threading
from unittest.mock import patch

import pytest

from tests.test_regress_lot57_core import MFA, ROLE, _runner


# --------------------------------------------------------------------------
# 1. The MFA chain is botocore's profile (AWS_DEFAULT_PROFILE first)
# --------------------------------------------------------------------------

def test_mfa_profile_from_aws_default_profile_prompts_in_the_main_thread(tmp_path, monkeypatch):
    """Bug (lot 60): AWS_PROFILE was taken before AWS_DEFAULT_PROFILE, the reverse of
    botocore: the MFA prompt ran in worker threads again (Ctrl-C hung)."""
    import botocore.credentials
    config = tmp_path / "awsconfig"
    config.write_text("[profile plain]\naws_access_key_id = AKIAFAKE\naws_secret_access_key = x\n"
                      "region = us-east-1\n"
                      f"[profile mfa]\nrole_arn = {ROLE}\nsource_profile = plain\nmfa_serial = {MFA}\n"
                      "region = us-east-1\n")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "none"))
    monkeypatch.setenv("AWS_PROFILE", "plain")
    monkeypatch.setenv("AWS_DEFAULT_PROFILE", "mfa")
    threads = []

    def prompt(self):
        threads.append(threading.current_thread() is threading.main_thread())
        raise KeyboardInterrupt

    runner = _runner(tmp_path, "profiles:\n  a:\n    regions: [us-east-1]\n")
    with patch.object(botocore.credentials.AssumeRoleCredentialFetcher, "_assume_role_kwargs", prompt), \
            pytest.raises(KeyboardInterrupt):
        runner.run_parallel({}, max_parallel=2)
    assert threads == [True]


# --------------------------------------------------------------------------
# 2. A non-MFA ~/.aws/config role with STS down fails before its scan
# --------------------------------------------------------------------------

def test_non_mfa_role_with_sts_down_fails_the_profile(tmp_path, monkeypatch):
    """Bug (lot 60): deferred credentials were not resolved in the worker: the
    profile scanned with every check failing and showed "Completed"."""
    config = tmp_path / "awsconfig"
    config.write_text("[profile src]\naws_access_key_id = AKIAFAKE\naws_secret_access_key = x\nregion = us-east-1\n"
                      f"[profile role]\nrole_arn = {ROLE}\nsource_profile = src\nregion = us-east-1\n")
    for name, value in {"AWS_CONFIG_FILE": str(config), "AWS_SHARED_CREDENTIALS_FILE": str(tmp_path / "none"),
                        "AWS_MAX_ATTEMPTS": "1", "AWS_ENDPOINT_URL": "http://127.0.0.1:9",
                        "AWS_EC2_METADATA_DISABLED": "true"}.items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.delenv("AWS_DEFAULT_PROFILE", raising=False)
    scanned = []
    runner = _runner(tmp_path, "profiles:\n  a:\n    aws_profile: role\n    regions: [us-east-1]\n")
    with patch("kosty.core.multi_profile_runner.EngineScanner", side_effect=lambda *a, **k: scanned.append(1)):
        runner.run_parallel({}, max_parallel=1)
    assert scanned == [] and runner.errors["a"]["unavailable"] is True


# --------------------------------------------------------------------------
# 3. A Deny on one's own user counts in this partition and account only
# --------------------------------------------------------------------------

@pytest.mark.parametrize("resource", ["arn:aws:iam:us-east-1:*:user/${aws:username}",
                                      "arn:aws-cn:iam::*:user/${aws:username}"])
def test_deny_on_own_user_with_a_region_or_another_partition_matches_nothing(resource):
    from tests.test_regress_lot25_iam import _iam_018, _user
    allow = {"Effect": "Allow", "Action": "iam:PutUserPolicy", "Resource": "arn:aws:iam::*:user/${aws:username}"}
    deny = {"Effect": "Deny", "Action": "iam:PutUserPolicy", "Resource": resource}
    assert ("CRITICAL", "User can escalate via PutUserPolicy") in _iam_018(users=[_user("alice", allow, deny)])


def test_fallback_deny_on_another_accounts_own_user_is_not_counted():
    """Fallback path (account unknown): an explicit account in the Deny may be another."""
    from kosty.providers.aws.services.iam._permissions import _Permissions, _extract
    perms = _Permissions()
    perms.user_path = "/"
    # (Version 2012-10-17: without it ${aws:username} is literal text, lot 175 review)
    _extract({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "iam:PutUserPolicy", "Resource": "arn:aws:iam::*:user/${aws:username}"},
        {"Effect": "Deny", "Action": "iam:PutUserPolicy",
         "Resource": "arn:aws:iam::999999999999:user/${aws:username}"}]}, perms)
    assert perms.allows("iam:PutUserPolicy")


# --------------------------------------------------------------------------
# 4. ${aws:ResourceOrgPaths} is not a pinning variable
# --------------------------------------------------------------------------

def test_resource_org_paths_variable_pins_nothing():
    from tests.test_regress_lot59_security_cost import _public
    assert _public({"StringNotLike": {"aws:PrincipalOrgPaths": "${aws:ResourceOrgPaths}"}}, effect="Deny")
