"""Regression tests for lot 51 (3.13.1, iteration 4): core findings of the 10th audit."""

import hashlib
import importlib.machinery
import sys
import threading
from unittest.mock import patch

import pytest
from botocore.exceptions import ClientError, EndpointConnectionError
from click.testing import CliRunner

from kosty.core.models import ScanResult

ROLE = "arn:aws:iam::123456789012:role/Audit"


def _cli(tmp_path, monkeypatch, config, args, **invoke):
    from kosty.cli import cli
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    (tmp_path / "kosty.yaml").write_text(config)
    return CliRunner().invoke(cli, ["--config-file", "kosty.yaml"] + args, **invoke)


# --------------------------------------------------------------------------
# 1. role_arn: throttled / unreachable STS is "service unavailable" (5)
# --------------------------------------------------------------------------

@pytest.mark.parametrize("error", [
    ClientError({"Error": {"Code": "Throttling", "Message": "Rate exceeded"}}, "AssumeRole"),
    EndpointConnectionError(endpoint_url="https://sts.us-east-1.amazonaws.com"),
])
def test_role_arn_with_unavailable_sts_exits_5(tmp_path, monkeypatch, error):
    """Bug: every AssumeRole failure of a kosty.yaml role_arn exited 3 "Cannot proceed
    without valid role access", throttling included (the ~/.aws/config path gave 5)."""
    with patch("kosty.providers.aws.assume.assumed_session", side_effect=error):
        result = _cli(tmp_path, monkeypatch, f"default:\n  role_arn: {ROLE}\n  regions: [us-east-1]\n",
                      ["ec2", "audit"])
    assert result.exit_code == 5, result.output
    assert "Cannot proceed without valid role access" not in result.output


def test_profiles_with_unavailable_sts_exit_5(tmp_path, monkeypatch):
    error = ClientError({"Error": {"Code": "Throttling", "Message": "Rate exceeded"}}, "AssumeRole")
    with patch("kosty.providers.aws.assume.assumed_session", side_effect=error):
        result = _cli(tmp_path, monkeypatch,
                      f"default:\n  role_arn: {ROLE}\n  regions: [us-east-1]\nprofiles:\n  prod:\n"
                      f"    role_arn: {ROLE}\n", ["audit", "--profiles"])
    assert result.exit_code == 5, result.output


def test_role_arn_access_denied_still_exits_3(tmp_path, monkeypatch):
    error = ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "AssumeRole")
    with patch("kosty.providers.aws.assume.assumed_session", side_effect=error):
        result = _cli(tmp_path, monkeypatch, f"default:\n  role_arn: {ROLE}\n  regions: [us-east-1]\n",
                      ["ec2", "audit"])
    assert result.exit_code == 3


# --------------------------------------------------------------------------
# 2. MFA: an empty code is refused; --profiles prompts in the main thread
# --------------------------------------------------------------------------

def test_empty_mfa_code_is_refused(tmp_path, monkeypatch):
    """Bug: pressing Enter at the MFA prompt assumed the role without MFA."""
    calls = []
    with patch("kosty.providers.aws.assume.assumed_session", side_effect=lambda *a, **k: calls.append(k)), \
            patch("builtins.input", return_value=""):
        result = _cli(tmp_path, monkeypatch,
                      f"default:\n  role_arn: {ROLE}\n  mfa_serial: arn:aws:iam::123456789012:mfa/me\n"
                      "  regions: [us-east-1]\n", ["ec2", "audit"])
    assert result.exit_code == 3 and calls == []
    assert "MFA" in result.output


def test_profiles_ask_the_mfa_code_in_the_main_thread(tmp_path, monkeypatch):
    """Bug: the prompt ran in a worker thread: Ctrl-C left the process waiting on
    input(), and the next Enter assumed the role without MFA."""
    prompts, tokens = [], []

    def ask(prompt=""):
        prompts.append(threading.current_thread() is threading.main_thread())
        return "123456"

    error = ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "AssumeRole")

    def assume(*args, **kwargs):
        tokens.append(kwargs.get("token_code"))
        raise error

    with patch("kosty.providers.aws.assume.assumed_session", side_effect=assume), patch("builtins.input", ask):
        _cli(tmp_path, monkeypatch,
             f"default:\n  regions: [us-east-1]\nprofiles:\n  prod:\n    role_arn: {ROLE}\n"
             "    mfa_serial: arn:aws:iam::123456789012:mfa/me\n", ["audit", "--profiles"])
    assert prompts == [True] and tokens == ["123456"]


# --------------------------------------------------------------------------
# 3. Loader: a stray extension module never replaces a verified helper
# --------------------------------------------------------------------------

def _tree(tmp_path, pkg, files):
    services = tmp_path / pkg / "services"
    for rel in files:
        (services / rel).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / pkg / "__init__.py").write_text("")
    for rel, text in files.items():
        (services / rel).write_text(text)
    lines = [hashlib.sha256(text.encode()).hexdigest() + "  " + rel for rel, text in files.items()]
    (services / "plugins.sha256").write_text("\n".join(lines) + "\n")
    return services


@pytest.fixture
def clean_modules():
    names = []
    yield names
    for pkg in names:
        for name in [m for m in sys.modules if m == pkg or m.startswith(pkg + ".")]:
            del sys.modules[name]


def test_stray_extension_does_not_shadow_a_verified_helper(tmp_path, capsys, monkeypatch, clean_modules):
    """Bug: the import system prefers _helper.<ext suffix> over _helper.py: the
    verified-source hook stepped aside and the extension was loaded instead."""
    from kosty.core.loader import PluginLoader
    pkg = "pkg_lot51a"
    clean_modules.append(pkg)
    check = f"# a check using a helper of another package (bedrock -> iam._authz)\nfrom {pkg}.services.z._helper import X\n"
    helper = "# helper module, long enough to be loaded by the plugin loader...\nX = 1\nprint('GOOD helper ran')\n"
    services = _tree(tmp_path, pkg, {"a/check_a.py": check, "z/_helper.py": helper, "__init__.py": "",
                                     "a/__init__.py": "", "z/__init__.py": ""})
    (services / "z" / ("_helper" + importlib.machinery.EXTENSION_SUFFIXES[0])).write_bytes(b"not a real extension")
    monkeypatch.syspath_prepend(str(tmp_path))
    loader = PluginLoader()
    loader.load_directory(str(services), strict=True)
    assert "GOOD helper ran" in capsys.readouterr().out
    assert loader.errors == []   # the check importing it ran too


def test_fixed_package_init_is_allowed_again(tmp_path, monkeypatch, clean_modules):
    """Bug: a package __init__.py refused by one load stayed blocked after it was fixed."""
    from kosty.core.loader import PluginLoader
    pkg = "pkg_lot51b"
    clean_modules.append(pkg)
    check = f"# check of package a, importing a helper of z natively...\nfrom {pkg}.services.z._helper import X\n"
    helper = "# helper module, long enough to be loaded by the plugin loader...\nX = 1\n"
    services = _tree(tmp_path, pkg, {"a/check_a.py": check, "z/_helper.py": helper, "__init__.py": "",
                                     "a/__init__.py": "", "z/__init__.py": ""})
    monkeypatch.syspath_prepend(str(tmp_path))
    (services / "z" / "__init__.py").write_text("# tampered\n")
    PluginLoader().load_directory(str(services), strict=True)
    (services / "z" / "__init__.py").write_text("")
    for name in [m for m in sys.modules if m.startswith(pkg)]:
        del sys.modules[name]
    second = PluginLoader()
    second.load_directory(str(services), strict=True)
    assert second.errors == []
