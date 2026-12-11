"""Regression tests of lot 170 (audit 44, cost): bedrock-011 / bedrock-012 (--deep) passed
epoch MILLISECONDS to CloudWatch Logs StartQuery, whose startTime / endTime are "epoch time,
the number of seconds since January 1, 1970, 00:00:00 UTC" (CloudWatch Logs API reference):
the window started in the year 58,893 and the queries never returned a row (no finding, ever),
since 3.0.0. With --days up to 36500 (lot 169), a start before 1970 also became negative,
which botocore refuses (min 0)."""
import time
from datetime import datetime, timedelta, timezone
from unittest import mock

import pytest

NOW = datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc)


def test_query_window_is_in_seconds():
    from kosty.providers.aws.services.bedrock._logs_insights import query_window
    start, end = query_window(7, now=NOW)
    assert end == int(NOW.timestamp()) and end < 10 ** 11
    assert end - start == 7 * 86400


@pytest.mark.parametrize('days', [20708, 36500, 10 ** 7])
def test_query_window_start_clamped_to_the_epoch(days):
    from kosty.providers.aws.services.bedrock._logs_insights import query_window
    start, end = query_window(days, now=NOW)
    assert start >= 0 and end == int(NOW.timestamp())


def _fake_session(seen):
    logs = mock.MagicMock()
    bedrock = mock.MagicMock()
    bedrock.get_model_invocation_logging_configuration.return_value = {
        'loggingConfig': {'cloudWatchConfig': {'logGroupName': 'g'}}}
    session = mock.MagicMock()
    session.client.side_effect = lambda svc, **k: logs if svc == 'logs' else bedrock
    return session


@pytest.mark.parametrize('module,func', [
    ('kosty.providers.aws.services.bedrock.check_premium_model_sizing', 'check_premium_model_for_simple_tasks'),
    ('kosty.providers.aws.services.bedrock.check_batch_eligible', None),
])
def test_deep_checks_query_in_seconds(module, func):
    """Bug (audit 44): startTime 1796360065925 (ms) — read as seconds, the year 58,893."""
    import importlib
    mod = importlib.import_module(module)
    func = func or next(n for n in dir(mod) if n.startswith('check_'))
    seen = {}

    def spy(client, **params):
        seen.update(params)
        return []
    usage = importlib.import_module('kosty.providers.aws.services.bedrock._usage')
    with mock.patch.object(mod, 'run_query', spy), \
            mock.patch.object(usage, 'bedrock_used', return_value=True), \
            mock.patch.object(mod, 'get_account_id', return_value='123456789012', create=True):
        getattr(mod, func)(_fake_session(seen), 'us-east-1', days=7, deep=True)
    now = time.time()
    assert seen, 'the query was not run'
    assert abs(seen['endTime'] - now) < 120, seen
    assert seen['endTime'] - seen['startTime'] == 7 * 86400 or abs(seen['endTime'] - seen['startTime'] - 7 * 86400) <= 1
    assert seen['startTime'] < 10 ** 11
