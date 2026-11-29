"""CloudWatch Logs Insights helper for the --deep Bedrock checks (no check here)."""

import time
from typing import Any, List, Optional

TERMINAL_FAILURES = ('Failed', 'Cancelled', 'Timeout')


def run_query(logs: Any, timeout: int = 30, sleep=None, **params) -> Optional[List[Any]]:
    """Run a Logs Insights query and return its rows, or None when it did not complete.

    The previous loops read whatever partial results a still-Running query had
    after 30 s, treated Failed/Cancelled like Complete, and never stopped the
    query, which kept running (and billing). Here only a Complete query yields
    rows; on timeout the query is stopped.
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
            return None
    try:
        logs.stop_query(queryId=query_id)
    except Exception:
        pass  # best effort: the query may have finished meanwhile
    return None
