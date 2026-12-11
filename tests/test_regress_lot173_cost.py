"""Regression tests of lot 173 (audit 45, cost): bedrock-011 / bedrock-012 (--deep).

Until lot 170 both checks queried the wrong period and never found anything; reading real
rows, audit 45 found:
1. bedrock-012 called any bursting modelId "batch-eligible ... 50% cheaper": provisioned
   models ("Batch inference isn't supported for provisioned models"), models without batch
   inference ("Supported Regions and models for batch inference", Bedrock user guide) and
   streaming calls (ConverseStream / InvokeModelWithResponseStream) all counted;
2. bedrock-011 dropped a premium model called through an application inference profile
   (the logged modelId, "The model ID or inference profile ID used for the invocation", is
   then an opaque ARN): GetInferenceProfile `models[].modelArn` names the model;
3. bedrock-011 read a row without output token count as "0 out" (short answers);
4. invocation logging delivered to Amazon S3 only: both checks returned a clean "no
   findings" though nothing was analysed;
5. run_query left a started query running (billed) when GetQueryResults raised (Ctrl-C /
   SIGTERM of the CLI still abandon it: os._exit from the main thread; AWS ends a query
   after 60 minutes of runtime);
6. bedrock-011's `limit 20` (by call count) could hide a premium model below 20 busier ids.
"""
import importlib
from unittest import mock

import pytest
from botocore.exceptions import ClientError

from kosty.core.exit_codes import exit_code_for_errors
from kosty.providers.aws.error_utils import collect_contained_errors
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS

SIZING = ('check_premium_model_sizing', 'check_premium_model_for_simple_tasks')
BATCH = ('check_batch_eligible', 'check_on_demand_batch_eligible')
SONNET = 'anthropic.claude-sonnet-4-5-20250929-v1:0'
HAIKU = 'anthropic.claude-3-haiku-20240307-v1:0'
PROFILE = f'arn:aws:bedrock:us-east-1:{ACCOUNT_ID}:application-inference-profile/a1b2c3d4e5f6'
PROFILE2 = f'arn:aws:bedrock:us-east-1:{ACCOUNT_ID}:application-inference-profile/zz99yy88xx77'
SIMPLE = {'sumIn': 100 * 500, 'avgOut': 80, 'nIn': 500, 'nOut': 500, 'n': 500}   # short prompts and answers
BURST = {'peak': 400, 'perActiveHour': 20}


def _fm(model_id, region='us-east-1'):
    return f'arn:aws:bedrock:{region}::foundation-model/{model_id}'


def _table(rows):
    return [[{'field': k, 'value': str(v)} for k, v in row.items()] for row in rows]


def _run(check, rows, profiles=None, logging=None, collect=True):
    """Run a deep check on Logs Insights *rows*; *profiles* maps an inference profile ARN to
    its model ARNs (or to an exception GetInferenceProfile raises). Returns (findings,
    contained error messages, GetInferenceProfile identifiers asked, query parameters)."""
    module_name, func = check
    mod = importlib.import_module('kosty.providers.aws.services.bedrock.' + module_name)
    usage = importlib.import_module('kosty.providers.aws.services.bedrock._usage')
    bedrock = mock.MagicMock()
    bedrock.get_model_invocation_logging_configuration.return_value = {
        'loggingConfig': logging if logging is not None else {'cloudWatchConfig': {'logGroupName': 'g'}}}
    asked = []

    def get_inference_profile(inferenceProfileIdentifier):
        asked.append(inferenceProfileIdentifier)
        answer = (profiles or {})[inferenceProfileIdentifier]
        if isinstance(answer, Exception):
            raise answer
        return {'models': [{'modelArn': arn} for arn in answer]}
    bedrock.get_inference_profile.side_effect = get_inference_profile
    logs = mock.MagicMock()
    session = mock.MagicMock()
    session.client.side_effect = lambda svc, **k: logs if svc == 'logs' else bedrock
    seen = {}

    def query(client, **params):
        seen.update(params)
        return _table(rows)
    with mock.patch.object(mod, 'run_query', query), \
            mock.patch.object(usage, 'bedrock_used', return_value=True), \
            mock.patch.object(mod, 'get_account_id', return_value=ACCOUNT_ID):
        if not collect:
            return getattr(mod, func)(session, 'us-east-1', days=7, deep=True), [], asked, seen
        with collect_contained_errors(func, 'us-east-1') as contained:
            found = getattr(mod, func)(session, 'us-east-1', days=7, deep=True)
    return found, list(contained.messages), asked, seen


def _denied(operation='GetInferenceProfile'):
    return ClientError({'Error': {'Code': 'AccessDeniedException', 'Message': 'not authorized'},
                        'ResponseMetadata': {'HTTPStatusCode': 403, 'RequestId': 'r1'}}, operation)


def _not_found():
    return ClientError({'Error': {'Code': 'ResourceNotFoundException', 'Message': 'gone'},
                        'ResponseMetadata': {'HTTPStatusCode': 404, 'RequestId': 'r2'}}, 'GetInferenceProfile')


# --------------------------------------------------------------------------
# 1. bedrock-012: only models that support batch inference, only non-streaming calls
# --------------------------------------------------------------------------

NO_BATCH = [
    f'arn:aws:bedrock:us-east-1:{ACCOUNT_ID}:provisioned-model/abc123',   # "isn't supported for provisioned models"
    'stability.sd3-5-large-v1:0', 'cohere.rerank-v3-5:0', 'cohere.command-r-plus-v1:0',
    'amazon.titan-text-express-v1', 'us.anthropic.claude-opus-4-1-20250805-v1:0',
    'anthropic.claude-mythos-5',                      # absent from the AWS table
]
# Not judged (conservative), whether or not they support batch inference: the AWS table's
# "Custom model support" column lists some custom models (amazon.titan-embed-image-v1).
NOT_JUDGED = [
    'anthropic.claude-3-haiku-20240307-v1:0:200k',   # a provisioned-throughput context variant
    f'arn:aws:bedrock:us-east-1:{ACCOUNT_ID}:custom-model/amazon.titan-embed-image-v1/abcd',
    f'arn:aws:bedrock:us-east-1:{ACCOUNT_ID}:imported-model/xyz',
    'm', 'a1b2c3d4e5f6',                              # an unknown id / an opaque profile id
]


@pytest.mark.parametrize('model', NO_BATCH)
def test_bedrock_012_skips_models_without_batch_inference(model):
    """Bug (audit 45): every one of these was "batch-eligible ... 50% cheaper"."""
    found, errors, asked, _ = _run(BATCH, [dict(BURST, modelId=model)])
    assert found == [] and errors == [] and asked == []


@pytest.mark.parametrize('model', NOT_JUDGED)
def test_bedrock_012_does_not_judge_custom_imported_or_unknown_models(model):
    """Reported as batch-eligible by the audited code too; no finding now (not judged)."""
    found, errors, asked, _ = _run(BATCH, [dict(BURST, modelId=model)])
    assert found == [] and errors == [] and asked == []


BATCH_MODELS = [
    HAIKU, SONNET, 'us.anthropic.claude-sonnet-4-5-20250929-v1:0', 'eu.anthropic.claude-sonnet-4-5-20250929-v1:0',
    'global.anthropic.claude-opus-4-5-20251101-v1:0', 'anthropic.claude-opus-5', 'anthropic.claude-sonnet-4-6',
    'meta.llama3-1-405b-instruct-v1:0', 'amazon.nova-pro-v1:0', 'us.amazon.nova-premier-v1:0',
    'amazon.titan-embed-text-v2:0', 'mistral.mistral-large-2407-v1:0', 'openai.gpt-oss-120b-1:0',
    'qwen.qwen3-32b-v1:0', 'deepseek.v3-v1:0',
    _fm(HAIKU), f'arn:aws:bedrock:us-east-1:{ACCOUNT_ID}:inference-profile/us.anthropic.claude-3-7-sonnet-20250219-v1:0',
    'Anthropic.Claude-3-Haiku-20240307-v1:0',
]


@pytest.mark.parametrize('model', BATCH_MODELS)
def test_bedrock_012_still_reports_models_with_batch_inference(model):
    found, errors, asked, _ = _run(BATCH, [dict(BURST, modelId=model)])
    assert [f.resource_id for f in found] == [model] and errors == [] and asked == []
    assert 'Burst pattern (400 req/h peak vs 20 per active hour)' in found[0].issue


def test_bedrock_012_risk_uses_the_aws_wording():
    """Bedrock pricing: "select foundation models ... for batch inference at a 50% lower price
    compared to on-demand inference pricing"; batch generates responses asynchronously."""
    found, _, _, _ = _run(BATCH, [dict(BURST, modelId=HAIKU)])
    risk = found[0].risk
    assert '50% lower price' in risk and 'asynchronous' in risk and 'non-streaming' in found[0].issue
    assert 'Batch Inference API is 50% cheaper' not in risk


def test_bedrock_012_counts_only_non_streaming_calls():
    """ConverseStream / InvokeModelWithResponseStream are interactive (a chat streaming its
    answer): the hourly counts are of the logged `operation` Converse and InvokeModel only."""
    _, _, _, seen = _run(BATCH, [])
    query = seen['queryString']
    assert query.startswith('filter operation in ["Converse", "InvokeModel"] | stats count() as n by modelId,')
    assert 'Stream' not in query


def test_bedrock_012_query_keeps_every_bursting_model():
    """`limit 10` after the burst filter: ten unsupported models (provisioned ...) hid the
    supported ones; the query also drops peaks of 50 or less (the Python test stays)."""
    _, _, _, seen = _run(BATCH, [])
    query = seen['queryString']
    assert '| filter peak > perActiveHour * 5 and peak > 50 |' in query
    assert query.endswith('| sort peak desc | limit 10000') and 'limit 10 ' not in query + ' '
    assert 'avg(n) as perActiveHour' in query and 'pct(' not in query   # mean of the active hours


def test_bedrock_012_judges_the_model_behind_an_application_inference_profile():
    found, errors, asked, _ = _run(BATCH, [dict(BURST, modelId=PROFILE), dict(BURST, modelId=PROFILE2)], profiles={
        PROFILE: [_fm(HAIKU, 'us-east-1'), _fm(HAIKU, 'us-west-2')],
        PROFILE2: [_fm('anthropic.claude-opus-4-1-20250805-v1:0')]})
    assert [f.resource_id for f in found] == [PROFILE] and errors == []
    assert f'application inference profile of {HAIKU}' in found[0].issue
    assert asked == [PROFILE, PROFILE2]


def test_bedrock_012_profile_with_one_unsupported_model_is_not_reported():
    found, _, _, _ = _run(BATCH, [dict(BURST, modelId=PROFILE)], profiles={
        PROFILE: [_fm(HAIKU), _fm('cohere.command-r-plus-v1:0')]})
    assert found == []


@pytest.mark.parametrize('row', [
    {'modelId': HAIKU, 'peak': 50, 'perActiveHour': 2},
    {'modelId': HAIKU, 'peak': 400, 'perActiveHour': 0},
])
def test_bedrock_012_thresholds_unchanged(row):
    assert _run(BATCH, [row])[0] == []


def test_bedrock_012_threshold_is_checked_before_resolving_a_profile():
    found, errors, asked, _ = _run(BATCH, [{'modelId': PROFILE, 'peak': 40, 'perActiveHour': 2}],
                                   profiles={PROFILE: [_fm(HAIKU)]})
    assert found == [] and asked == []


def test_batch_table_cites_the_aws_page():
    from kosty.providers.aws.services.bedrock import check_batch_eligible
    import inspect
    source = inspect.getsource(check_batch_eligible)
    assert 'Supported Regions and models for batch inference' in source
    assert "isn't supported for provisioned models" in source


# --------------------------------------------------------------------------
# 2. bedrock-011: premium model behind an application inference profile
# --------------------------------------------------------------------------

def test_bedrock_011_judges_a_sonnet_behind_an_application_inference_profile():
    """Bug (audit 45): the opaque `...:application-inference-profile/<id>` modelId was never premium."""
    found, errors, asked, _ = _run(SIZING, [dict(SIMPLE, modelId=PROFILE)],
                                   profiles={PROFILE: [_fm(SONNET, 'us-east-1'), _fm(SONNET, 'us-west-2')]})
    assert [f.resource_id for f in found] == [PROFILE] and errors == [] and asked == [PROFILE]
    assert f'application inference profile of {SONNET}' in found[0].issue


@pytest.mark.parametrize('models', [
    [_fm(SONNET), _fm(HAIKU)],                                                    # one is not premium
    [_fm(SONNET), f'arn:aws:bedrock:us-east-1:{ACCOUNT_ID}:custom-model/x/y'],    # not a foundation model
    [f'arn:aws:bedrock:us-east-1:{ACCOUNT_ID}:provisioned-model/abc', _fm(SONNET)],
    [f'arn:aws:bedrock:us-east-1:{ACCOUNT_ID}:custom-model/{SONNET}/abcd'],      # a custom Sonnet: not judged
    [],
])
def test_bedrock_011_profile_judged_only_when_every_model_is_known_and_premium(models):
    found, errors, _, _ = _run(SIZING, [dict(SIMPLE, modelId=PROFILE)], profiles={PROFILE: models})
    assert found == [] and errors == []


def test_bedrock_011_profile_id_asked_as_logged():
    """The report keeps 3.13.0's lower-case resource id; GetInferenceProfile gets the ARN as logged."""
    logged = PROFILE.replace('a1b2c3d4e5f6', 'A1b2C3d4E5f6')
    found, _, asked, _ = _run(SIZING, [dict(SIMPLE, modelId=logged)], profiles={logged: [_fm(SONNET)]})
    assert asked == [logged] and [f.resource_id for f in found] == [logged.lower()]


def test_bedrock_011_profile_of_a_haiku_is_not_premium():
    found, errors, _, _ = _run(SIZING, [dict(SIMPLE, modelId=PROFILE)], profiles={PROFILE: [_fm(HAIKU)]})
    assert found == [] and errors == []


def test_bedrock_011_profile_resolved_only_for_a_simple_workload():
    """GetInferenceProfile only for rows the token thresholds already flag (one call each)."""
    rows = [dict(SIMPLE, modelId=PROFILE, sumIn=5000 * 500), dict(SIMPLE, modelId=SONNET)]
    found, _, asked, _ = _run(SIZING, rows, profiles={PROFILE: [_fm(SONNET)]})
    assert asked == [] and [f.resource_id for f in found] == [SONNET]


def test_bedrock_011_denied_profile_is_recorded_and_the_others_still_judged():
    """AccessDenied on bedrock:GetInferenceProfile: recorded like other access errors (exit 4)."""
    found, errors, asked, _ = _run(SIZING, [dict(SIMPLE, modelId=PROFILE), dict(SIMPLE, modelId=SONNET)],
                                   profiles={PROFILE: _denied()})
    assert [f.resource_id for f in found] == [SONNET] and asked == [PROFILE]
    assert len(errors) == 1 and 'AccessDeniedException' in errors[0]
    assert exit_code_for_errors(errors) == 4


def test_bedrock_011_denied_profile_outside_the_engine_raises():
    """A check called directly sees a permission error (handle_check_error's convention)."""
    with pytest.raises(ClientError):
        _run(SIZING, [dict(SIMPLE, modelId=PROFILE)], profiles={PROFILE: _denied()}, collect=False)


def test_bedrock_011_deleted_profile_is_skipped_without_error():
    found, errors, _, _ = _run(SIZING, [dict(SIMPLE, modelId=PROFILE)], profiles={PROFILE: _not_found()})
    assert found == [] and errors == []


def test_profile_resolution_is_cached_per_profile_and_region():
    """Both checks, each with the profile: one GetInferenceProfile per profile and region
    (same credentials); a failure is not cached (the next check records its own)."""
    from kosty.providers.aws.services.bedrock import _logs_insights
    bedrock = mock.MagicMock()
    bedrock.get_inference_profile.return_value = {'models': [{'modelArn': _fm(SONNET)}]}
    session = mock.MagicMock()
    for _ in range(3):
        assert _logs_insights.model_ids(session, bedrock, 'us-east-1', PROFILE) == (SONNET,)
    assert bedrock.get_inference_profile.call_count == 1
    bedrock.get_inference_profile.assert_called_with(inferenceProfileIdentifier=PROFILE)
    _logs_insights.model_ids(session, bedrock, 'eu-west-1', PROFILE)
    assert bedrock.get_inference_profile.call_count == 2
    other = mock.MagicMock()   # other credentials
    _logs_insights.model_ids(other, bedrock, 'us-east-1', PROFILE)
    assert bedrock.get_inference_profile.call_count == 3
    _logs_insights.clear_cache()
    _logs_insights.model_ids(session, bedrock, 'us-east-1', PROFILE)
    assert bedrock.get_inference_profile.call_count == 4

    failing = mock.MagicMock()
    failing.get_inference_profile.side_effect = _not_found()
    for _ in range(2):
        assert _logs_insights.model_ids(session, failing, 'us-east-1', PROFILE2) == ()
    assert failing.get_inference_profile.call_count == 2


@pytest.mark.parametrize('model_id,expected', [
    (SONNET, (SONNET,)),
    ('us.anthropic.claude-sonnet-4-5-20250929-v1:0', ('us.anthropic.claude-sonnet-4-5-20250929-v1:0',)),
    (_fm(SONNET), (SONNET,)),
    (f'arn:aws:bedrock:us-east-1:{ACCOUNT_ID}:inference-profile/us.{SONNET}', (f'us.{SONNET}',)),
    (f'arn:aws-us-gov:bedrock:us-gov-west-1::foundation-model/{SONNET}', (SONNET,)),
    (f'arn:aws:bedrock:us-east-1:{ACCOUNT_ID}:provisioned-model/abc123', ()),
    (f'arn:aws:bedrock:us-east-1:{ACCOUNT_ID}:custom-model/x/y', ()),
    ('', ()),
    (None, ()),
])
def test_model_ids_without_api_call(model_id, expected):
    from kosty.providers.aws.services.bedrock import _logs_insights
    bedrock = mock.MagicMock()
    assert _logs_insights.model_ids(mock.MagicMock(), bedrock, 'us-east-1', model_id) == expected
    assert bedrock.get_inference_profile.call_count == 0


def test_get_inference_profile_shape_against_the_botocore_model():
    """The call and the response read match the Bedrock API model (Stubber validates both)."""
    from kosty.providers.aws.services.bedrock import _logs_insights
    aws = StubbedAWS()
    aws.stub('bedrock').add_response('get_inference_profile', {
        'inferenceProfileName': 'team-a', 'inferenceProfileArn': PROFILE, 'inferenceProfileId': 'a1b2c3d4e5f6',
        'status': 'ACTIVE', 'type': 'APPLICATION',
        'models': [{'modelArn': _fm(SONNET, 'us-east-1')}, {'modelArn': _fm(SONNET, 'us-west-2')}]},
        {'inferenceProfileIdentifier': PROFILE})
    with aws:
        ids = _logs_insights.model_ids(aws.session, aws.client('bedrock'), aws.region, PROFILE)
    assert ids == (SONNET,)


# --------------------------------------------------------------------------
# 3. bedrock-011: a row without output token count
# --------------------------------------------------------------------------

def test_bedrock_011_row_without_output_count_is_not_short_answers():
    """Bug (audit 45): avgOut absent read as 0 -> "/ 0 out" (short answers)."""
    row = {'modelId': SONNET, 'sumIn': 300 * 500, 'nIn': 500, 'n': 500}
    assert _run(SIZING, [row])[0] == []
    assert _run(SIZING, [dict(row, avgOut=0, nOut=0)])[0] == []
    found = _run(SIZING, [dict(row, avgOut=80, nOut=1)])[0]
    assert len(found) == 1 and '/ 80 out' in found[0].issue


def test_bedrock_011_query_counts_output_tokens_and_reads_every_model():
    """`limit 20` by call count could hide a premium model below 20 busier ids."""
    _, _, _, seen = _run(SIZING, [])
    query = seen['queryString']
    assert 'count(output.outputTokenCount) as nOut' in query
    assert query.endswith('| limit 10000') and 'limit 20' not in query


def test_bedrock_011_calls_named_are_the_calls_judged():
    """The averages are over the calls that logged a token count (nIn): the text and the
    100-call floor use them, not every call (throttled ones included)."""
    found = _run(SIZING, [dict(SIMPLE, modelId=SONNET, nIn=400, nOut=400, n=900)])[0]
    assert len(found) == 1 and '400 calls' in found[0].issue and '900' not in found[0].issue
    assert _run(SIZING, [dict(SIMPLE, modelId=SONNET, sumIn=100 * 100, nIn=100, nOut=100, n=900)])[0] == []
    assert len(_run(SIZING, [dict(SIMPLE, modelId=SONNET, sumIn=100 * 101, nIn=101, nOut=101, n=101)])[0]) == 1


def test_bedrock_011_scope_is_explicit():
    """The premium families judged are Claude ones: the description says so."""
    import inspect
    source = inspect.getsource(importlib.import_module('kosty.providers.aws.services.bedrock.check_premium_model_sizing'))
    assert 'description="Detect premium Claude models used for simple tasks"' in source


# --------------------------------------------------------------------------
# 4. Invocation logging delivered to Amazon S3 only
# --------------------------------------------------------------------------

S3_ONLY = {'s3Config': {'bucketName': 'my-bedrock-logs'}, 'textDataDeliveryEnabled': True}


@pytest.mark.parametrize('check', [SIZING, BATCH])
def test_s3_only_logging_is_not_a_clean_result(check):
    """Bug (audit 45): [] and nothing recorded, a clean "no findings" with nothing analysed.
    Recorded as a contained error (a warning): the exit code is unchanged (0)."""
    found, errors, _, seen = _run(check, [dict(SIMPLE, **BURST, modelId=SONNET)], logging=S3_ONLY)
    assert found == [] and seen == {}
    assert len(errors) == 1 and 'Amazon S3 only' in errors[0] and 'CloudWatch Logs' in errors[0]
    assert 'results may be incomplete' in errors[0]
    assert exit_code_for_errors(errors) == 0


@pytest.mark.parametrize('check', [SIZING, BATCH])
@pytest.mark.parametrize('logging', [{}, {'cloudWatchConfig': {'logGroupName': ''}}, {'s3Config': {'bucketName': ''}}])
def test_no_logging_stays_a_clean_result(check, logging):
    """No invocation logging at all: bedrock-001 reports it; nothing to analyse here."""
    found, errors, _, seen = _run(check, [], logging=logging)
    assert (found, errors, seen) == ([], [], {})


@pytest.mark.parametrize('check', [SIZING, BATCH])
def test_s3_and_cloudwatch_logging_is_queried(check):
    found, errors, _, seen = _run(check, [], logging=dict(S3_ONLY, cloudWatchConfig={'logGroupName': 'g'}))
    assert seen['logGroupName'] == 'g' and errors == []


# --------------------------------------------------------------------------
# 5. run_query stops any query it started that did not complete
# --------------------------------------------------------------------------

def _logs(statuses=None, error=None):
    logs = mock.MagicMock()
    logs.start_query.return_value = {'queryId': 'q'}
    if error is not None:
        logs.get_query_results.side_effect = error
    else:
        logs.get_query_results.side_effect = [{'status': s, 'results': [[{'field': 'n', 'value': '1'}]]}
                                              for s in statuses]
    return logs


def _query(logs, **kw):
    from kosty.providers.aws.services.bedrock._logs_insights import run_query
    return run_query(logs, sleep=kw.pop('sleep', lambda s: None), logGroupName='g', startTime=0, endTime=1,
                     queryString='x', **kw)


def test_run_query_stops_the_query_when_polling_fails():
    """Bug (audit 45): a GetQueryResults error left the query running (and billing)."""
    logs = _logs(error=RuntimeError('ThrottlingException'))
    with pytest.raises(RuntimeError):
        _query(logs)
    logs.stop_query.assert_called_once_with(queryId='q')


def test_run_query_stops_the_query_when_its_thread_is_interrupted():
    """An interrupt raised in the polling thread itself (a check called directly) runs the
    ``finally``. Not the CLI's Ctrl-C / SIGTERM: the CLI exits with os._exit() from the main
    thread while the check polls in an engine worker, which abandons the query (AWS ends it
    after 60 minutes of runtime)."""
    logs = _logs(['Running', 'Running'])

    def sleep(seconds, calls=[]):
        calls.append(seconds)
        if len(calls) == 2:
            raise KeyboardInterrupt
    with pytest.raises(KeyboardInterrupt):
        _query(logs, sleep=sleep)
    logs.stop_query.assert_called_once_with(queryId='q')


def test_run_query_stop_error_does_not_hide_the_original_one():
    logs = _logs(error=RuntimeError('poll failed'))
    logs.stop_query.side_effect = RuntimeError('stop failed')
    with pytest.raises(RuntimeError, match='poll failed'):
        _query(logs)


@pytest.mark.parametrize('status', ['Complete', 'Failed', 'Cancelled', 'Timeout'])
def test_run_query_does_not_stop_a_finished_query(status):
    logs = _logs(['Running', status])
    with collect_contained_errors('x', 'us-east-1'):
        _query(logs)
    assert logs.stop_query.call_count == 0


def test_run_query_timeout_stops_once_and_records():
    logs = mock.MagicMock()
    logs.start_query.return_value = {'queryId': 'q'}
    logs.get_query_results.return_value = {'status': 'Running'}
    logs.stop_query.side_effect = RuntimeError('already finished')
    with collect_contained_errors('x', 'us-east-1') as contained:
        assert _query(logs, timeout=3) is None
    logs.stop_query.assert_called_once_with(queryId='q')
    assert len(contained.messages) == 1 and 'did not complete in 3 s' in contained.messages[0]


def test_run_query_start_failure_stops_nothing():
    logs = mock.MagicMock()
    logs.start_query.side_effect = RuntimeError('LimitExceededException')
    with pytest.raises(RuntimeError):
        _query(logs)
    assert logs.stop_query.call_count == 0


# --------------------------------------------------------------------------
# Neighbours unchanged
# --------------------------------------------------------------------------

def test_bedrock_011_direct_premium_model_still_reported():
    found, errors, asked, _ = _run(SIZING, [dict(SIMPLE, modelId=SONNET), dict(SIMPLE, modelId=HAIKU)])
    assert [f.resource_id for f in found] == [SONNET] and errors == [] and asked == []
    assert 'avg 100 in / 80 out, 500 calls' in found[0].issue


def test_bedrock_011_provisioned_model_not_resolved():
    model = f'arn:aws:bedrock:us-east-1:{ACCOUNT_ID}:provisioned-model/abc123'
    found, errors, asked, _ = _run(SIZING, [dict(SIMPLE, modelId=model)])
    assert (found, errors, asked) == ([], [], [])
