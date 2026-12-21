"""Lot 111 (29th audit): tests for mutants that survived the suite."""

import asyncio
import signal
import threading

import pytest

from kosty.core import interrupts


def test_cancel_running_loop_marks_the_loop_and_cancels_its_tasks():
    async def main():
        other = asyncio.ensure_future(asyncio.sleep(10))
        await asyncio.sleep(0)
        assert interrupts.cancel_running_loop() is True
        loop = asyncio.get_running_loop()
        assert loop._kosty_cancelled is True
        try:
            await asyncio.sleep(0)   # this task is cancelled too
        except asyncio.CancelledError:
            pass
        await asyncio.sleep(0)
        return other.cancelled()
    loop = asyncio.new_event_loop()
    try:
        assert loop.run_until_complete(main())
    finally:
        loop.close()


def test_cancel_running_loop_outside_a_loop():
    assert interrupts.cancel_running_loop() is False


def test_executor_drops_queued_calls_after_an_interrupt():
    gate = threading.Event()
    executor = interrupts._InterruptibleExecutor(max_workers=1)
    executor.submit(gate.wait, 5)
    queued = executor.submit(lambda: 1)
    interrupts.INTERRUPTED.append(signal.SIGINT)
    executor.shutdown()   # neither waits nor runs the queued call
    assert queued.cancelled()
    gate.set()


def test_cancelled_error_without_interrupt_is_not_keyboard_interrupt():
    async def scan():
        raise asyncio.CancelledError
    with pytest.raises(asyncio.CancelledError):
        interrupts.run_async(scan())


def test_rds015_cluster_subscriptions_do_not_cover_instances():
    from tests.test_regress_lot107_security import _rds015, _sub
    [finding] = _rds015([dict(_sub([]), SourceType="db-cluster")])
    assert finding.issue == "No RDS event subscription for instance events"
    assert finding.details == {"instances_not_covered": ["db1"]}


def test_cloudtrail_data_events_only_risk_text():
    from tests.test_regress_lot101_core import _ct
    trail = {"Name": "t", "TrailARN": "t", "IsMultiRegionTrail": True, "HomeRegion": "us-east-1"}
    [finding], _ = _ct([trail], {"t": {"EventSelectors": [{"IncludeManagementEvents": False}]}})
    assert finding.risk.startswith("Control-plane API activity")


def test_beanstalk_oversized_advice():
    from kosty.providers.aws.services._pricing import managed_by_note
    note = managed_by_note({"Tags": [{"Key": "elasticbeanstalk:environment-name", "Value": "web"}]}, "oversized")
    assert note == " (managed by Elastic Beanstalk environment web: change the environment's instance type)"


def test_failed_plugin_keeps_warnings_of_other_modules(tmp_path, clean_registry, monkeypatch):
    from kosty.core.loader import PluginLoader
    from kosty.core.registry import register_check

    @register_check(check_id="aws-keep-111", service="K", provider="aws", finding_type=None, description="x")
    def original(session, region, **kw):
        return []
    monkeypatch.syspath_prepend(str(tmp_path))
    (tmp_path / "lot111w").mkdir()
    (tmp_path / "lot111w" / "__init__.py").write_text("")
    (tmp_path / "lot111w" / "zz_over.py").write_text(
        "from kosty.core.registry import register_check\n"
        "@register_check(check_id='aws-keep-111', service='K', provider='aws', finding_type=None, description='x')\n"
        "def c(session, region, **kw):\n    return []\n")
    (tmp_path / "lot111w" / "aa_bad.py").write_text("# a plugin that fails while it is imported\n"
                                                    "import lot111w.zz_over\nraise RuntimeError('boom')\n")
    with pytest.warns(UserWarning, match="Duplicate check_id"):
        PluginLoader().load_directory(str(tmp_path))
    assert any("lot111w.zz_over overrides" in w for w in clean_registry._warnings)
