"""Batched CloudWatch metric reads for check plugins.

Checks used to call ``GetMetricStatistics`` once per resource (and twice for
read + write metrics): one API call per instance, function, database, volume,
table ... per region. ``GetMetricData`` answers up to 500 metric queries per
call, so a region with 300 instances needs 1 call instead of 300.
"""

import sys
import threading
from typing import Any, Dict, Hashable, Iterable, List, Sequence, Tuple

from kosty.providers.aws.error_utils import handle_check_error, is_permission_error, record_check_error
from kosty.providers.aws.pagination import iter_pages

MAX_QUERIES_PER_CALL = 500

_CLAMP_WARNED = set()
_CLAMP_LOCK = threading.Lock()


def metric_window_days(days):
    """The days of a window read from CloudWatch metrics: *days*, at most METRIC_DAYS_MAX (455).

    "Data points with a period of 3600 seconds (1 hour) are available for 455 days (15
    months)" (CloudWatch User Guide, Metrics concepts, Metrics retention): a longer window
    reads no more data, and judging "launched inside the window" on it left out instances
    with 455 days of history. A larger --days / idle_days is accepted (as in 3.13.0) and
    clamped here, said once per value on stderr; an age (ec2-001's part of `ec2 audit
    --days`) keeps the full value.
    """
    from kosty.core.config import METRIC_DAYS_MAX
    if not isinstance(days, (int, float)) or isinstance(days, bool) or days <= METRIC_DAYS_MAX:
        return days
    with _CLAMP_LOCK:
        first = days not in _CLAMP_WARNED
        _CLAMP_WARNED.add(days)
    if first:
        print(f"⚠️  {days} days: CloudWatch keeps hourly metric data {METRIC_DAYS_MAX} days, the metric "
              f"windows (idle / oversized EC2 and RDS, idle SageMaker endpoints) use {METRIC_DAYS_MAX} days",
              file=sys.stderr)
    return METRIC_DAYS_MAX


# (key, namespace, metric name, dimensions)
MetricQuery = Tuple[Hashable, str, str, Sequence[Dict[str, str]]]


def metric_values(cw: Any, queries: Iterable[MetricQuery], start, end, period: int,
                  stat: str) -> Dict[Hashable, List[float]]:
    """Return {key: [values]} for the queries CloudWatch answered.

    ``[]`` means CloudWatch has no datapoint (no traffic). A query whose
    result failed (StatusCode InternalError / Forbidden, or its own call
    failing) is **left out**: callers must treat a missing key as unknown,
    never as zero traffic. The error is recorded for the scan report.

    The values are the per-period statistics GetMetricStatistics returned as
    Datapoints, so callers keep their arithmetic (sum of Sums, mean of
    Averages, max of Maximums).

    A batch that fails as a whole (a role without cloudwatch:GetMetricData,
    which the policy documented up to 3.8 did not grant; one invalid query;
    throttling after retries) is retried one GetMetricStatistics per query,
    as before 3.9.0: slower, and only the failing queries are unknown.
    """
    queries = list(queries)
    values: Dict[Hashable, List[float]] = {}
    if _empty_window(start, end):
        # GetMetricData rejects it and the fallback would read "no datapoint"
        # as no traffic: every metric stays unknown.
        return values
    for start_index in range(0, len(queries), MAX_QUERIES_PER_CALL):
        batch = queries[start_index:start_index + MAX_QUERIES_PER_CALL]
        ids = {f"q{start_index + i}": key for i, (key, *_rest) in enumerate(batch)}
        metric_queries = [{
            'Id': query_id,
            'MetricStat': {
                'Metric': {'Namespace': namespace, 'MetricName': metric_name, 'Dimensions': list(dimensions)},
                'Period': period,
                'Stat': stat,
            },
            'ReturnData': True,
        } for query_id, (_key, namespace, metric_name, dimensions) in zip(ids, batch)]
        try:
            pages = list(iter_pages(cw, 'get_metric_data', MetricDataQueries=metric_queries,
                                    StartTime=start, EndTime=end))
        except Exception as exc:
            if not is_permission_error(exc):
                record_check_error(exc)  # visible; the per-query path answers
            _per_query(cw, batch, values, start, end, period, stat)
            continue
        batch_values: Dict[Hashable, List[float]] = {key: [] for key in ids.values()}
        failed, statuses = set(), set()
        for page in pages:
            for result in page.get('MetricDataResults', []) or []:
                key = ids.get(result.get('Id'))
                if key is None:
                    continue
                if result.get('StatusCode') in _FAILED_STATUSES:
                    failed.add(key)
                    statuses.add(result['StatusCode'])
                    continue
                batch_values[key].extend(result.get('Values', []) or [])
        if failed:
            record_check_error(RuntimeError(f"GetMetricData: no data for {len(failed)} metric(s)"
                                            f" (StatusCode {', '.join(sorted(statuses))})"))
        values.update({key: v for key, v in batch_values.items() if key not in failed})
    return values


def _empty_window(start, end) -> bool:
    from datetime import datetime
    return isinstance(start, datetime) and isinstance(end, datetime) and start >= end


# PartialData only means "more on the next page" (the paginator follows it).
_FAILED_STATUSES = ('InternalError', 'Forbidden')


def _per_query(cw, batch, values, start, end, period, stat) -> None:
    """GetMetricStatistics per query; a failing query stays unknown (left out)."""
    for key, namespace, metric_name, dimensions in batch:
        try:
            values[key] = _statistics(cw, namespace, metric_name, dimensions, start, end, period, stat)
        except Exception as exc:
            handle_check_error(exc)  # permission errors propagate, as before 3.9.0


# GetMetricStatistics returns at most 1440 datapoints per call.
MAX_DATAPOINTS_PER_STATISTICS_CALL = 1440


def _statistics(cw, namespace, metric_name, dimensions, start, end, period, stat) -> List[float]:
    """GetMetricStatistics for one metric (fallback when a GetMetricData batch fails).

    The window is split into chunks of at most 1440 periods: an hourly
    90-day window (2160 periods) is rejected as a whole.
    """
    from datetime import datetime, timedelta
    if not (isinstance(start, datetime) and isinstance(end, datetime)):
        bounds = [(start, end)]
    else:
        chunk = timedelta(seconds=period * MAX_DATAPOINTS_PER_STATISTICS_CALL)
        bounds, cursor = [], start
        while cursor < end:
            bounds.append((cursor, min(cursor + chunk, end)))
            cursor = bounds[-1][1]
    values: List[float] = []
    for chunk_start, chunk_end in bounds:
        answer = cw.get_metric_statistics(Namespace=namespace, MetricName=metric_name,
                                          Dimensions=list(dimensions), StartTime=chunk_start, EndTime=chunk_end,
                                          Period=period, Statistics=[stat])
        values += [dp[stat] for dp in answer.get('Datapoints', []) or [] if stat in dp]
    return values
