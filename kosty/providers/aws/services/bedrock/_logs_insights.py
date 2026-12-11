"""CloudWatch Logs Insights helper for the --deep Bedrock checks (no check here)."""

import time
from typing import Any, List, Optional

from kosty.providers.aws.error_utils import record_check_error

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
    rows; on timeout the query is stopped.

    A query that does not complete is recorded on the running check (its
    results are incomplete: "check continued; results may be incomplete"), so
    the scan does not read it as "nothing found"; a Complete query without rows
    (no invocation logged) is a clean result.
    """
    sleep = sleep or time.sleep  # looked up at call time (tests can patch time.sleep)
    query_id = logs.start_query(**params)['queryId']
    for _ in range(timeout):
        sleep(1)
        result = logs.get_query_results(queryId=query_id)
        status = result.get('status')
        if status == 'Complete':
            return result.get('results', [])
        if status in TERMINAL_FAILURES:
            record_check_error(RuntimeError(f"CloudWatch Logs Insights query ended {status}: no result read"))
            return None
    try:
        logs.stop_query(queryId=query_id)
    except Exception:
        pass  # best effort: the query may have finished meanwhile
    record_check_error(RuntimeError(f"CloudWatch Logs Insights query did not complete in {timeout} s"
                                    " (stopped): no result read"))
    return None
