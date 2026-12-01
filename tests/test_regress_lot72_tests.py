"""Regression tests for lot 72 (3.13.1, 17th audit): isolation, SIGTERM, mutation gaps."""

import os
import signal
import subprocess
import sys
import threading
import time
from unittest.mock import patch

import pytest

from tests.test_regress_lot57_core import MFA, ROLE, _runner

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


# --------------------------------------------------------------------------
# 1. The isolation covers HOME and extra botocore models
# --------------------------------------------------------------------------

def test_home_and_data_path_are_isolated():
    assert "AWS_DATA_PATH" not in os.environ
    assert not os.path.exists(os.path.join(os.environ["HOME"], ".kosty"))
    assert not os.path.exists(os.path.join(os.environ["HOME"], ".aws", "models"))


# --------------------------------------------------------------------------
# 2. SIGTERM (docker stop) stops the scan as Ctrl-C does
# --------------------------------------------------------------------------

@pytest.mark.skipif(sys.platform == "win32", reason="POSIX signals")
def test_sigterm_stops_the_scan():
    """Bug: as PID 1 in a container, Python ignored SIGTERM: `docker stop` waited
    the grace period and killed the container (exit 137)."""
    script = (
        "import os, signal, sys, threading, time\n"
        "from kosty import cli as m\n"
        "threading.Thread(target=time.sleep, args=(30,)).start()\n"
        "@m.cli.command('boom')\n"
        "def boom():\n"
        "    os.kill(os.getpid(), signal.SIGTERM)\n"
        "    time.sleep(5)\n"
        "sys.argv = ['kosty', 'boom']\n"
        "m.main()\n")
    start = time.monotonic()
    out = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=25,
                         cwd=ROOT, env=dict(os.environ, PYTHONPATH=ROOT))
    # lot 74: 143 (128 + SIGTERM), as when the process was killed by it
    assert time.monotonic() - start < 10 and out.returncode == 143 and "Aborted!" in out.stderr


# --------------------------------------------------------------------------
# 3. Mutation gaps
# --------------------------------------------------------------------------

def test_profiles_with_an_aws_config_mfa_role_start_last(tmp_path, monkeypatch):
    """Dropping the ~/.aws/config MFA detection from the ordering survived."""
    import botocore.credentials
    from kosty.core.multi_profile_runner import MultiProfileRunner
    config = tmp_path / "awsconfig"
    config.write_text("[profile src]\naws_access_key_id = AKIAFAKE\naws_secret_access_key = x\nregion = us-east-1\n"
                      f"[profile mfa]\nrole_arn = {ROLE}\nsource_profile = src\nmfa_serial = {MFA}\n"
                      "region = us-east-1\n")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    started, both, seen = [], threading.Event(), []

    def fake(self, profile, cli_args, prepared=None):
        started.append(profile)
        if {"a", "b"} <= set(started):
            both.set()
        return {"profile": profile, "status": "success", "errors": [], "total_issues": 0, "total_savings": 0,
                "timestamp": "", "reporter": None}

    def prompt(self):
        seen.append(both.wait(5))
        raise KeyboardInterrupt

    runner = _runner(tmp_path, "profiles:\n  m:\n    aws_profile: mfa\n    regions: [us-east-1]\n"
                               "  a:\n    regions: [us-east-1]\n  b:\n    regions: [us-east-1]\n")
    with patch.object(MultiProfileRunner, "_run_profile_audit", fake), \
            patch.object(botocore.credentials.AssumeRoleCredentialFetcher, "_assume_role_kwargs", prompt), \
            pytest.raises(KeyboardInterrupt):
        runner.run_parallel({}, max_parallel=3)
    assert seen == [True]


def test_deny_listing_own_user_after_another_arn():
    from tests.test_regress_lot25_iam import _iam_018, _user
    self_arn = "arn:aws:iam::*:user/${aws:username}"
    allow = {"Effect": "Allow", "Action": "iam:PutUserPolicy", "Resource": self_arn}
    deny = {"Effect": "Deny", "Action": "iam:PutUserPolicy", "Resource": ["arn:aws:iam::*:role/*", self_arn]}
    assert ("CRITICAL", "User can escalate via PutUserPolicy") not in _iam_018(users=[_user("alice", allow, deny)])


@pytest.mark.parametrize("permission", [
    {"Ipv6Ranges": [{"CidrIpv6": f"2001:db8:{i:x}::/48"} for i in range(60)]},
    {"PrefixListIds": [{"PrefixListId": f"pl-{i:08x}"} for i in range(60)]},
    {"UserIdGroupPairs": [{"GroupId": f"sg-{i:08x}"} for i in range(60)]},
])
def test_sg_006_counts_every_kind_of_target(permission):
    from unittest.mock import MagicMock
    from kosty.providers.aws.services.sg import check_sg_advanced
    module = sys.modules[check_sg_advanced.check_complex_security_groups.__module__]
    group = {"GroupId": "sg-1", "GroupName": "big", "IpPermissionsEgress": [],
             "IpPermissions": [dict({"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443}, **permission)]}
    with patch.object(module, "iter_items", return_value=iter([group])), \
            patch.object(module, "get_account_id", return_value="123456789012"):
        [finding] = module.check_complex_security_groups(MagicMock(), "us-east-1")
    assert "60 rules" in finding.issue
