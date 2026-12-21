"""Regression tests for lot 104 (3.13.1, 27th audit): core, CLI, config, loader."""

import signal
import threading
from unittest.mock import MagicMock, patch

import pytest

from tests.test_regress_lot78_core import _cli


# --------------------------------------------------------------------------
# 1. Ctrl-C with only daemon threads still busy (per-service engine thread):
#    abandoned at once, not joined by the interpreter for minutes
# --------------------------------------------------------------------------

def test_interrupt_with_busy_daemon_threads_exits_at_once():
    import os
    import kosty.cli as cli_module
    stop = threading.Event()

    def scan(*args, **kwargs):
        threading.Thread(target=stop.wait, daemon=True).start()   # an AWS call in flight
        os.kill(os.getpid(), signal.SIGINT)
        stop.wait(5)

    class Exited(Exception):
        pass

    before, before_term = signal.getsignal(signal.SIGINT), signal.getsignal(signal.SIGTERM)
    try:
        with patch.object(cli_module.cli, "main", side_effect=scan), \
                patch.object(os, "_exit", side_effect=Exited) as exit_now:
            with pytest.raises(Exited):
                cli_module.main()
        exit_now.assert_called_once_with(1)
    finally:
        stop.set()
        signal.signal(signal.SIGINT, before)
        signal.signal(signal.SIGTERM, before_term)


def test_embedding_main_can_restore_signal_handlers():
    """Bug: after kosty.cli.main(), SIGINT stayed ignored for the host program."""
    import kosty.cli as cli_module
    before_int, before_term = signal.getsignal(signal.SIGINT), signal.getsignal(signal.SIGTERM)
    with patch.object(cli_module.cli, "main", side_effect=SystemExit(0)):
        with pytest.raises(SystemExit):
            cli_module.main(restore_signals=True)
    assert signal.getsignal(signal.SIGINT) is before_int
    assert signal.getsignal(signal.SIGTERM) is before_term


# --------------------------------------------------------------------------
# 2. Empty save_to of a profile: kosty audit refuses it too; --profiles ignores it
# --------------------------------------------------------------------------

def test_full_audit_refuses_profile_empty_save_to(tmp_path, monkeypatch):
    """Bug (lot 101): `kosty audit --profile p` wrote its report to the current directory."""
    from kosty.providers.aws import session_utils
    session = MagicMock()
    session.get_credentials.return_value = object()
    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=session), \
            patch.object(session_utils, "rejected_credentials", return_value=""):
        result = _cli(tmp_path, monkeypatch, ["audit", "--profile", "p", "--output", "json"],
                      config='profiles:\n  p:\n    regions: [us-east-1]\n    save_to: ""\n')
    assert result.exit_code == 1 and "'save_to' is empty" in result.output
    assert not list(tmp_path.glob("kosty_*"))


def test_profile_empty_save_to_with_default_save_to(tmp_path):
    """Bug: with a default save_to, a profile's empty one failed the profile under --profiles."""
    from kosty.core.config import ConfigManager
    (tmp_path / "kosty.yaml").write_text('default:\n  save_to: reports/\nprofiles:\n  p:\n    save_to: ""\n')
    ConfigManager(config_file=str(tmp_path / "kosty.yaml"), profile="p")   # no ConfigValidationError


# --------------------------------------------------------------------------
# 3. Loader: a half-failed plugin puts back the check it overrode;
#    the manifest root belongs to each directory
# --------------------------------------------------------------------------

def test_half_failed_plugin_keeps_the_check_it_overrode(tmp_path, clean_registry):
    from kosty.core.loader import PluginLoader
    from kosty.core.registry import register_check

    @register_check(check_id="aws-keep-001", service="Keep", provider="aws", finding_type=None, description="x")
    def original(session, region, **kw):
        return []
    plugin = tmp_path / "svc" / "zz_bad.py"
    plugin.parent.mkdir()
    (plugin.parent / "__init__.py").write_text("")
    plugin.write_text("from kosty.core.registry import register_check\n"
                      "@register_check(check_id='aws-keep-001', service='Keep', provider='aws', finding_type=None,"
                      " description='x')\ndef c(session, region, **kw):\n    return []\nraise RuntimeError('boom')\n")
    warnings = list(clean_registry._warnings)
    with pytest.warns(UserWarning, match="Duplicate check_id"):
        PluginLoader().load_directory(str(tmp_path))
    assert clean_registry.get_check("aws-keep-001")["func"] is original
    assert clean_registry._warnings == warnings


def test_manifest_root_is_per_directory(tmp_path):
    from kosty.core.loader import PluginLoader
    loader = PluginLoader()
    loader._manifest_root = "/elsewhere"
    with patch.object(loader, "_load_manifest", return_value=None):
        loader.load_directory(str(tmp_path))
    assert loader._manifest_root is None


# --------------------------------------------------------------------------
# 4. Config: tag rules with unknown fields, merged rules, `=` as a value
# --------------------------------------------------------------------------

def test_tag_rule_with_unknown_field_is_refused(tmp_path):
    """Bug: `Value: prod` (typo) loaded silently and excluded every value of env."""
    from kosty.core.config import ConfigManager
    from kosty.core.exceptions import ConfigValidationError
    (tmp_path / "kosty.yaml").write_text("exclude:\n  tags:\n    - {key: env, Value: prod}\n")
    with pytest.raises(ConfigValidationError, match="unknown field.*Value"):
        ConfigManager(config_file=str(tmp_path / "kosty.yaml"))


def test_merged_tag_rule_keeps_its_text(tmp_path):
    from kosty.core.config import ConfigManager
    (tmp_path / "kosty.yaml").write_text("base: &b {key: Cost}\nexclude:\n  tags:\n    - <<: *b\n      value: 1.50\n")
    manager = ConfigManager(config_file=str(tmp_path / "kosty.yaml"))
    assert manager.should_exclude_by_tags([{"Key": "Cost", "Value": "1.50"}])


def test_equals_sign_region_is_a_region_error(tmp_path):
    from kosty.core.config import ConfigManager
    from kosty.core.exceptions import ConfigValidationError
    (tmp_path / "kosty.yaml").write_text("default:\n  regions: [=]\n")
    with pytest.raises(ConfigValidationError) as raised:
        ConfigManager(config_file=str(tmp_path / "kosty.yaml"))
    assert "YAML" not in str(raised.value) and "=" in str(raised.value)
