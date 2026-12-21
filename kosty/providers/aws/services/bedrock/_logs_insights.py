"""Helpers of the --deep Bedrock checks (no check here): CloudWatch Logs Insights queries
and the foundation model behind a logged modelId."""

import re
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

from kosty.providers.aws.error_utils import handle_check_error, record_check_error
from kosty.providers.aws.session_utils import _session_key

TERMINAL_FAILURES = ('Failed', 'Cancelled', 'Timeout')


def as_number(value):
    """A Logs Insights result value (a string: "60", "60.0", "20.75") as a float; a missing or
    unreadable one is 0, so one odd row does not drop the region's other rows."""
    try:
        number = float(value)
    except (TypeError, ValueError):
        return 0.0
    return number if number == number and number not in (float('inf'), float('-inf')) else 0.0


def query_window(days, now=None):
    """(startTime, endTime) of a Logs Insights query over the last *days* days, in epoch
    SECONDS as StartQuery wants them ("Specified as epoch time, the number of seconds since
    January 1, 1970, 00:00:00 UTC", CloudWatch Logs API reference). The checks passed
    milliseconds since 3.0.0: the window started in the year 58,893 and the queries never
    returned a row. The start is clamped to the epoch (StartQuery's minimum is 0)."""
    from datetime import datetime, timedelta, timezone
    now = now or datetime.now(timezone.utc)
    end = int(now.timestamp())
    try:
        start = int((now - timedelta(days=days)).timestamp())
    except OverflowError:
        start = 0
    return max(0, start), end


def run_query(logs: Any, timeout: int = 30, sleep=None, **params) -> Optional[List[Any]]:
    """Run a Logs Insights query and return its rows, or None when it did not complete.

    The previous loops read whatever partial results a still-Running query had
    after 30 s, treated Failed/Cancelled like Complete, and never stopped the
    query, which kept running (and billing). Here only a Complete query yields
    rows; a query this call started and that did not finish is stopped when the wait
    times out or GetQueryResults raises (until 3.13.1 only the timeout stopped it), and
    when the check's own thread is interrupted. Ctrl-C / SIGTERM of the kosty CLI do not
    stop it: the CLI exits with os._exit() from the main thread while the check polls in
    an engine worker, so this ``finally`` never runs there, and no AWS call is made on
    the signal exit path; such a query is abandoned and AWS ends it ("Queries time out
    after 60 minutes of runtime", CloudWatch Logs API reference, StartQuery).

    A query that does not complete is recorded on the running check (its
    results are incomplete: "check continued; results may be incomplete"), so
    the scan does not read it as "nothing found"; a Complete query without rows
    (no invocation logged) is a clean result.
    """
    sleep = sleep or time.sleep  # looked up at call time (tests can patch time.sleep)
    query_id = logs.start_query(**params)['queryId']
    finished = False
    try:
        for _ in range(timeout):
            sleep(1)
            result = logs.get_query_results(queryId=query_id)
            status = result.get('status')
            if status == 'Complete':
                finished = True
                return result.get('results', [])
            if status in TERMINAL_FAILURES:
                finished = True
                record_check_error(RuntimeError(f"CloudWatch Logs Insights query ended {status}: no result read"))
                return None
    finally:
        if not finished:
            try:
                logs.stop_query(queryId=query_id)
            except Exception:
                pass  # best effort: the query may have finished meanwhile; the first error is kept
    record_check_error(RuntimeError(f"CloudWatch Logs Insights query did not complete in {timeout} s"
                                    " (stopped): no result read"))
    return None


def cloudwatch_log_group(config: Any) -> str:
    """The CloudWatch Logs group of a GetModelInvocationLoggingConfiguration answer, or ''.

    Logging delivered to Amazon S3 only is recorded on the running check (a warning, the
    exit code unchanged): these checks read the logs with CloudWatch Logs Insights, so
    nothing was analysed, which must not read as "nothing found" (until 3.13.1 it did).
    No logging at all stays a clean result: bedrock-001 reports it.
    """
    logging_config = (config or {}).get('loggingConfig') or {}
    log_group = (logging_config.get('cloudWatchConfig') or {}).get('logGroupName') or ''
    if not log_group and (logging_config.get('s3Config') or {}).get('bucketName'):
        record_check_error(RuntimeError(
            "Bedrock model invocation logging is delivered to Amazon S3 only: this check reads"
            " it with CloudWatch Logs Insights (a CloudWatch Logs destination is needed), nothing analysed"))
    return log_group


# The foundation model behind a logged modelId ("The model ID or inference profile ID used
# for the invocation", Bedrock user guide, "Monitor model invocation using CloudWatch Logs
# and Amazon S3", Log entry format).
_BEDROCK_ARN = re.compile(r'^arn:aws[a-z-]*:bedrock:[^:]*:[^:]*:([a-z-]+)/(.+)$')
_PROFILE_CACHE: Dict[Tuple[str, str, str], Tuple[str, ...]] = {}
_PROFILE_LOCK = threading.Lock()


def clear_cache() -> None:
    with _PROFILE_LOCK:
        _PROFILE_CACHE.clear()


def model_ids(session: Any, bedrock: Any, region: str, model_id: Any) -> Tuple[str, ...]:
    """The model id(s) a logged *model_id* invokes, or () when they cannot be known.

    - a model id or a cross-Region (system-defined) inference profile id
      (``us.anthropic.claude-...``): itself;
    - a ``foundation-model/<id>`` or ``inference-profile/<id>`` ARN: its id;
    - an ``application-inference-profile/<id>`` ARN (opaque): the models of
      GetInferenceProfile (``models[].modelArn``), read once per profile, region and
      credentials; an error is recorded (an AccessDenied sets exit code 4) and not cached,
      a deleted profile (ResourceNotFound) is skipped;
    - a provisioned, custom or imported model: () (their model is not judged).
    """
    model_id = str(model_id or '')
    match = _BEDROCK_ARN.match(model_id)
    if not match:
        return (model_id,) if model_id else ()
    resource_type, resource_id = match.groups()
    if resource_type in ('foundation-model', 'inference-profile'):
        return (resource_id,)
    if resource_type != 'application-inference-profile':
        return ()
    key = _session_key(session)
    cache_key = (key, region, model_id) if key else None
    if cache_key is not None:
        with _PROFILE_LOCK:
            if cache_key in _PROFILE_CACHE:
                return _PROFILE_CACHE[cache_key]
    try:
        profile = bedrock.get_inference_profile(inferenceProfileIdentifier=model_id)
    except Exception as exc:
        handle_check_error(exc)   # a deleted profile (ResourceNotFound) is not recorded
        return ()
    ids = []
    for model in profile.get('models') or []:
        arn = _BEDROCK_ARN.match(str(model.get('modelArn') or ''))
        # a profile copies a foundation model or a cross-Region profile: one model ARN per
        # destination Region, the same model
        resolved = arn.group(2) if arn and arn.group(1) == 'foundation-model' else None
        if resolved is None:
            return ()   # anything else: unknown, not judged
        if resolved not in ids:
            ids.append(resolved)
    result = tuple(ids)
    if cache_key is not None:
        with _PROFILE_LOCK:
            _PROFILE_CACHE[cache_key] = result
    return result
