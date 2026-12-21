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


@pytest.mark.parametrize('days', [20799, 36500, 10 ** 7])
def test_query_window_start_clamped_to_the_epoch(days):
    """On 2026-12-11 the epoch is 20798 days back: 20799 and more start at 0, not below."""
    from kosty.providers.aws.services.bedrock._logs_insights import query_window
    start, end = query_window(days, now=NOW)
    assert start == 0 and end == int(NOW.timestamp())


def test_query_window_just_after_the_epoch_is_not_clamped():
    from kosty.providers.aws.services.bedrock._logs_insights import query_window
    start, _ = query_window(20797, now=NOW)
    assert 0 < start < 2 * 86400


def _fake_session():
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
        getattr(mod, func)(_fake_session(), 'us-east-1', days=7, deep=True)
    now = time.time()
    assert seen, 'the query was not run'
    assert abs(seen['endTime'] - now) < 120, seen
    assert abs(seen['endTime'] - seen['startTime'] - 7 * 86400) <= 1
    assert seen['startTime'] < 10 ** 11


# Review of lot 170: the two checks get rows for the first time since they were added.

def _run(module_name, func, rows):
    import importlib
    mod = importlib.import_module('kosty.providers.aws.services.bedrock.' + module_name)
    usage = importlib.import_module('kosty.providers.aws.services.bedrock._usage')
    table = [[{'field': k, 'value': str(v)} for k, v in row.items()] for row in rows]
    with mock.patch.object(mod, 'run_query', return_value=table), \
            mock.patch.object(usage, 'bedrock_used', return_value=True), \
            mock.patch.object(mod, 'get_account_id', return_value='123456789012'):
        return getattr(mod, func)(_fake_session(), 'us-east-1', days=7, deep=True)


SONNET = 'anthropic.claude-sonnet-4-5-20250929-v1:0'
HAIKU = 'anthropic.claude-3-haiku-20240307-v1:0'


def _sizing(row):
    return _run('check_premium_model_sizing', 'check_premium_model_for_simple_tasks', [row])


def test_bedrock_011_counts_prompt_cache_tokens_as_input():
    """A Sonnet agent with a large cached context and short new turns (200 new input tokens a
    call, 20000 read from the prompt cache) is no "simple task"."""
    assert _sizing({'modelId': SONNET, 'sumIn': 200 * 500, 'sumCacheRead': 20000 * 500, 'avgOut': 80, 'nIn': 500, 'nOut': 500, 'n': 500}) == []
    assert _sizing({'modelId': SONNET, 'sumIn': 200 * 500, 'sumCacheWrite': 900 * 500, 'avgOut': 80, 'nIn': 500, 'nOut': 500, 'n': 500}) == []
    found = _sizing({'modelId': SONNET, 'sumIn': 200 * 500, 'sumCacheRead': 100 * 500, 'avgOut': 80, 'nIn': 500, 'nOut': 500, 'n': 500})
    assert len(found) == 1 and 'avg 300 in / 80 out, 500 calls' in found[0].issue
    assert 'prompt-cache' in found[0].risk


@pytest.mark.parametrize('value', ['500.0', '500'])
def test_bedrock_011_reads_decimal_strings(value):
    found = _sizing({'modelId': SONNET, 'sumIn': '100000.0', 'avgOut': '80.5', 'nIn': value, 'nOut': value, 'n': value})
    assert len(found) == 1 and '500 calls' in found[0].issue


def test_bedrock_011_odd_row_does_not_drop_the_others():
    found = _run('check_premium_model_sizing', 'check_premium_model_for_simple_tasks', [
        {'modelId': SONNET, 'sumIn': 'n/a', 'avgOut': '80', 'nIn': 'x', 'nOut': 'x', 'n': 'x'},
        {'modelId': SONNET, 'sumIn': 100000, 'avgOut': 80, 'nIn': 500, 'nOut': 500, 'n': 500}])
    assert len(found) == 1


def test_bedrock_012_says_per_active_hour_and_reads_decimals():
    found = _run('check_batch_eligible', 'check_on_demand_batch_eligible', [
        {'modelId': HAIKU, 'peak': '400.0', 'perActiveHour': '20.75'},
        {'modelId': 'us.' + HAIKU, 'peak': 'bad', 'perActiveHour': '1'},
        {'modelId': SONNET, 'peak': '60', 'perActiveHour': '2'}])   # lot 173: models with batch inference
    assert [f.resource_id for f in found] == [HAIKU, SONNET]
    assert 'Burst pattern (400 req/h peak vs 21 per active hour)' in found[0].issue


def test_queries_name_the_fields_the_checks_read():
    import importlib
    for module_name, func, fields in [
            ('check_premium_model_sizing', 'check_premium_model_for_simple_tasks',
             ['sumIn', 'sumCacheRead', 'sumCacheWrite', 'avgOut', ' n ', 'count(input.inputTokenCount) as nIn', 'input.cacheReadInputTokenCount',
              'input.cacheWriteInputTokenCount', 'input.inputTokenCount']),
            ('check_batch_eligible', 'check_on_demand_batch_eligible', ['peak', 'perActiveHour'])]:
        mod = importlib.import_module('kosty.providers.aws.services.bedrock.' + module_name)
        seen = {}
        usage = importlib.import_module('kosty.providers.aws.services.bedrock._usage')
        with mock.patch.object(mod, 'run_query', lambda c, **p: seen.update(p) or []), \
                mock.patch.object(usage, 'bedrock_used', return_value=True), \
                mock.patch.object(mod, 'get_account_id', return_value='123456789012'):
            getattr(mod, func)(_fake_session(), 'us-east-1', days=7, deep=True)
        for field in fields:
            assert field in seen['queryString'], (module_name, field)
        assert ' as avg ' not in seen['queryString']


@pytest.mark.parametrize('value,number', [
    ('60', 60.0), ('60.0', 60.0), ('20.75', 20.75), (None, 0.0), ('', 0.0), ('n/a', 0.0),
    ('nan', 0.0), ('inf', 0.0), ('-inf', 0.0), (7, 7.0)])
def test_as_number(value, number):
    from kosty.providers.aws.services.bedrock._logs_insights import as_number
    assert as_number(value) == number


def test_bedrock_011_threshold_is_strictly_under_500_input_tokens():
    assert _sizing({'modelId': SONNET, 'sumIn': 500 * 500, 'avgOut': 80, 'nIn': 500, 'nOut': 500, 'n': 500}) == []
    assert len(_sizing({'modelId': SONNET, 'sumIn': 499 * 500, 'avgOut': 80, 'nIn': 500, 'nOut': 500, 'n': 500})) == 1


def test_bedrock_011_averages_over_calls_that_logged_tokens():
    """Review of lot 170: 600 throttled / failed calls without a token count must not pull a
    2000-token average under 500 (count() would divide by 800)."""
    assert _sizing({'modelId': SONNET, 'sumIn': 2000 * 200, 'avgOut': 80, 'nIn': 200, 'nOut': 200, 'n': 800}) == []
    assert _sizing({'modelId': SONNET, 'avgOut': 80, 'nIn': 0, 'nOut': 0, 'n': 800}) == []
    found = _sizing({'modelId': SONNET, 'sumIn': 300 * 200, 'avgOut': 80, 'nIn': 200, 'nOut': 200, 'n': 800})
    assert len(found) == 1 and 'avg 300 in / 80 out, 200 calls' in found[0].issue   # lot 173: the calls judged
