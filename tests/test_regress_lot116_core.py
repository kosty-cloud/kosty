"""Regression tests for lot 116 (3.13.1, 30th audit, core): a check file
deleted from disk, an unknown check id, sys.exit in a check, profiles that are
not a mapping, exit codes after an interrupt, organization listing messages,
non-finite thresholds."""

import hashlib
import os
import signal
import threading
from unittest.mock import MagicMock, patch

import pytest


# --------------------------------------------------------------------------
# 1. A file listed in plugins.sha256 but deleted: a loader error
# --------------------------------------------------------------------------

def _plugins(tmp_path, files, manifest_extra=()):
    lines = []
    (tmp_path / "svc").mkdir()
    for rel, text in files.items():
        (tmp_path / rel).write_text(text)
        lines.append(f"{hashlib.sha256(text.encode()).hexdigest()}  {rel}")
    lines += [f"{'0' * 64}  {rel}" for rel in manifest_extra]
    (tmp_path / "plugins.sha256").write_text("\n".join(lines) + "\n")


def test_deleted_check_file_is_a_loader_error(tmp_path, clean_registry):
    """Bug: `kosty sns check-no-encryption` said "No issues found" with the
    check file deleted (strict mode too)."""
    from kosty.core.loader import PluginLoader
    _plugins(tmp_path, {"svc/__init__.py": ""}, manifest_extra=["svc/check_gone.py"])
    loader = PluginLoader()
    loader.load_directory(str(tmp_path))
    assert any("Missing plugin: svc/check_gone.py" in e for e in loader.errors)


def test_present_files_give_no_missing_error(tmp_path, clean_registry):
    from kosty.core.loader import PluginLoader
    body = ("from kosty.core.registry import register_check\n"
            "@register_check(check_id='aws-here-001', service='H', provider='aws', finding_type=None, description='x')\n"
            "def c(session, region, **kw):\n    return []\n")
    _plugins(tmp_path, {"svc/__init__.py": "", "svc/check_here.py": body})
    loader = PluginLoader()
    loader.load_directory(str(tmp_path))
    assert not any("Missing plugin" in e for e in loader.errors)
    assert clean_registry.get_check("aws-here-001") is not None


def test_unknown_check_id_exits_1(tmp_path, monkeypatch):
    from tests.test_regress_lot78_core import _cli
    from kosty.core.registry import registry
    from kosty.providers.aws import session_utils
    session = MagicMock()
    session.get_credentials.return_value = object()
    with patch.object(registry, "get_check", return_value=None), \
            patch("kosty.core.config.ConfigManager.get_aws_session", return_value=session), \
            patch.object(session_utils, "rejected_credentials", return_value=""):
        result = _cli(tmp_path, monkeypatch, ["sns", "check-no-encryption"], config="default:\n  regions: [us-east-1]\n")
    assert result.exit_code == 1 and "is not available" in result.output


# --------------------------------------------------------------------------
# 2. sys.exit inside a check fails that check only
# --------------------------------------------------------------------------

def test_check_calling_sys_exit_is_a_check_error(clean_registry):
    import sys
    from kosty.core.engine import ScanEngine
    from kosty.core.models import FindingType
    from kosty.core.registry import registry

    @registry.register(check_id="aws-exit-001", service="Exit", provider="aws", finding_type=FindingType.COST,
                       description="x")
    def bad(session, region, **kwargs):
        sys.exit(9)

    @registry.register(check_id="aws-fine-001", service="Exit", provider="aws", finding_type=FindingType.COST,
                       description="x")
    def fine(session, region, **kwargs):
        return []

    result = ScanEngine(max_workers=2).run_service(MagicMock(), ["us-east-1"], service="Exit")
    assert any("aws-exit-001" in e and "sys.exit(9)" in e for e in result.errors)


# --------------------------------------------------------------------------
# 3. profiles: a list or a scalar is a configuration error, not a traceback
# --------------------------------------------------------------------------

@pytest.mark.parametrize("profiles", ["[a, b]", "5"])
def test_profiles_not_a_mapping(tmp_path, profiles):
    from kosty.core.config import ConfigManager
    from kosty.core.exceptions import ConfigValidationError
    (tmp_path / "kosty.yaml").write_text(f"profiles: {profiles}\n")
    with pytest.raises(ConfigValidationError):
        ConfigManager(config_file=str(tmp_path / "kosty.yaml"))


# --------------------------------------------------------------------------
# 4. After an interrupt the console entry point always ends with os._exit
# --------------------------------------------------------------------------

def test_interrupt_without_live_threads_still_exits_with_its_code():
    """Bug: under `python -m`, CPython re-raised a KeyboardInterrupt it saw
    unhandled in exec'd code and died by SIGINT (130)."""
    import kosty.cli as cli_module

    def scan(*args, **kwargs):
        os.kill(os.getpid(), signal.SIGTERM)
        import time
        time.sleep(1)

    class Exited(Exception):
        pass
    # no other thread: threads left by earlier tests made the old condition true
    with patch.object(cli_module.cli, "main", side_effect=scan), patch.object(os, "_exit", side_effect=Exited) as exit_now, \
            patch.object(threading, "enumerate", return_value=[threading.main_thread()]):
        with pytest.raises(Exited):
            cli_module.main()
    exit_now.assert_called_once_with(143)


# --------------------------------------------------------------------------
# 5. Organization: no "No account to scan" after "Failed to list accounts"
# --------------------------------------------------------------------------

def test_listing_failure_prints_one_message(capsys):
    import asyncio
    from kosty.core.engine_scanner import EngineScanner
    scanner = EngineScanner(True, ["us-east-1"], 2, session=MagicMock())

    async def failed(session):
        scanner._org_failure = "ReadTimeoutError: read timeout"
        return []
    with patch.object(scanner, "_list_org_accounts", side_effect=failed):
        asyncio.run(scanner._run_organization_scan([]))
    err = capsys.readouterr().err
    assert "No account to scan" not in err
    assert any("no account to scan" in e for e in scanner.errors)


def test_empty_organization_still_says_so(capsys):
    import asyncio
    from kosty.core.engine_scanner import EngineScanner
    scanner = EngineScanner(True, ["us-east-1"], 2, session=MagicMock())

    async def empty(session):
        return []
    with patch.object(scanner, "_list_org_accounts", side_effect=empty):
        asyncio.run(scanner._run_organization_scan([]))
    assert "No account to scan" in capsys.readouterr().err


# --------------------------------------------------------------------------
# 6. Thresholds and timeouts must be finite
# --------------------------------------------------------------------------

@pytest.mark.parametrize("yaml_text", ["thresholds:\n  ec2_cpu: .nan\n", "thresholds:\n  ec2_cpu: .inf\n",
                                       "thresholds:\n  ec2_cpu: 0\n", "default:\n  read_timeout: .inf\n",
                                       "default:\n  connect_timeout: .nan\n", "default:\n  max_retries: true\n"])
def test_non_finite_or_invalid_numbers_are_refused(tmp_path, yaml_text):
    from kosty.core.config import ConfigManager
    from kosty.core.exceptions import ConfigValidationError
    (tmp_path / "kosty.yaml").write_text(yaml_text)
    with pytest.raises(ConfigValidationError):
        ConfigManager(config_file=str(tmp_path / "kosty.yaml"))


def test_valid_numbers_still_accepted(tmp_path):
    from kosty.core.config import ConfigManager
    (tmp_path / "kosty.yaml").write_text("thresholds:\n  ec2_cpu: 7.5\ndefault:\n  read_timeout: 30\n  max_retries: 0\n")
    ConfigManager(config_file=str(tmp_path / "kosty.yaml"))


def test_non_py_manifest_entries_are_not_plugins(tmp_path, clean_registry):
    from kosty.core.loader import PluginLoader
    _plugins(tmp_path, {"svc/__init__.py": ""}, manifest_extra=["svc/README.md"])
    loader = PluginLoader()
    loader.load_directory(str(tmp_path))
    assert not any("Missing plugin" in e for e in loader.errors)


def test_symlinked_directory_is_reported(tmp_path, clean_registry):
    """Review: os.walk does not follow a symlinked directory: its listed files
    were silently not loaded."""
    from kosty.core.loader import PluginLoader
    real = tmp_path / "elsewhere"
    real.mkdir()
    (real / "check_x.py").write_text("# x\n")
    _plugins(tmp_path, {"svc/__init__.py": ""}, manifest_extra=["linked/check_x.py"])
    (tmp_path / "linked").symlink_to(real, target_is_directory=True)
    loader = PluginLoader()
    loader.load_directory(str(tmp_path))
    assert any("Missing plugin: linked/check_x.py" in e and "symlinked" in e for e in loader.errors)


def test_missing_plugin_message_says_what_to_do(tmp_path, clean_registry):
    from kosty.core.loader import PluginLoader
    _plugins(tmp_path, {"svc/__init__.py": ""}, manifest_extra=["svc/check_gone.py"])
    loader = PluginLoader()
    loader.load_directory(str(tmp_path))
    [error] = [e for e in loader.errors if "Missing plugin" in e]
    assert "generate_manifest.py" in error and "reinstall" in error


def test_generated_manifest_uses_forward_slashes():
    import inspect
    import importlib.util
    spec = importlib.util.spec_from_file_location("gm", os.path.join(os.path.dirname(__file__), "..", "scripts",
                                                                     "generate_manifest.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert ".replace(os.sep, '/')" in inspect.getsource(module)
    with open(os.path.join(os.path.dirname(__file__), "..", "kosty", "providers", "aws", "services",
                           "plugins.sha256"), encoding="utf-8") as fh:
        assert "\\" not in fh.read()
