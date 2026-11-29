"""Batched CloudWatch metric reads for check plugins.

Checks used to call ``GetMetricStatistics`` once per resource (and twice for
read + write metrics): one API call per instance, function, database, volume,
table ... per region. ``GetMetricData`` answers up to 500 metric queries per
call, so a region with 300 instances needs 1 call instead of 300.
"""

from typing import Any, Dict, Hashable, Iterable, List, Sequence, Tuple

from kosty.providers.aws.error_utils import is_permission_error
from kosty.providers.aws.pagination import iter_pages

MAX_QUERIES_PER_CALL = 500

# (key, namespace, metric name, dimensions)
MetricQuery = Tuple[Hashable, str, str, Sequence[Dict[str, str]]]


def metric_values(cw: Any, queries: Iterable[MetricQuery], start, end, period: int,
                  stat: str) -> Dict[Hashable, List[float]]:
    """Return {key: [values]} for every query (``[]`` when CloudWatch has no data).

    The values are the per-period statistics GetMetricStatistics returned as
    Datapoints, so callers keep their arithmetic (sum of Sums, mean of
    Averages, max of Maximums).

    A role without cloudwatch:GetMetricData (the policy documented up to
    3.8 only granted GetMetricStatistics) falls back to one
    GetMetricStatistics per query: slower, same answer.
    """
    queries = list(queries)
    values: Dict[Hashable, List[float]] = {key: [] for key, *_ in queries}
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
                raise
            for key, namespace, metric_name, dimensions in batch:
                values[key] = _statistics(cw, namespace, metric_name, dimensions, start, end, period, stat)
            continue
        for page in pages:
            for result in page.get('MetricDataResults', []) or []:
                key = ids.get(result.get('Id'))
                if key is not None:
                    values[key].extend(result.get('Values', []) or [])
    return values


def _statistics(cw, namespace, metric_name, dimensions, start, end, period, stat) -> List[float]:
    """One GetMetricStatistics query (fallback when GetMetricData is denied)."""
    answer = cw.get_metric_statistics(Namespace=namespace, MetricName=metric_name,
                                      Dimensions=list(dimensions), StartTime=start, EndTime=end,
                                      Period=period, Statistics=[stat])
    return [dp[stat] for dp in answer.get('Datapoints', []) or [] if stat in dp]
