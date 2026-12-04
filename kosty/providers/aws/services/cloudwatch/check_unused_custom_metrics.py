import re
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.core.config import resolve_threshold
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3

# Namespaces AWS services publish to: AWS/EC2 ..., and SageMaker's
# /aws/sagemaker/Endpoints, /aws/sagemaker/TrainingJobs ... (instance metrics).
# Nothing to stop publishing there. CWAgent, ContainerInsights or
# CloudWatchSynthetics are billed per metric and stay reported.
_VENDED_PREFIXES = ('AWS/', '/aws/')


@register_check(
    check_id="aws-cloudwatch-003",
    service="CloudWatch",
    provider="aws",
    finding_type=FindingType.COST,
    description="Find custom metrics that no alarm uses",
)
def check_unused_custom_metrics(session: 'boto3.Session', region: str, days=30, **kwargs) -> List[Finding]:
    """Flag billed custom metrics that no alarm uses.

    ListMetrics only returns metrics that received data in the last two weeks,
    so the previous "no datapoints in 30 days" test could never fire. A listed
    custom metric is being published (and billed); the actionable question is
    whether anything consumes it. Metrics referenced by an alarm are kept;
    the rest are reported, capped at ``max_metrics`` findings. Dashboards
    are not inspected, so the risk text asks to check them before deleting.
    """
    cw = session.client('cloudwatch', region_name=region)
    account_id = get_account_id(session)
    findings = []

    # --max-metrics > kosty.yaml thresholds.max_metrics > 50 (the yaml value
    # used to override an explicit flag).
    max_metrics = resolve_threshold(kwargs, 'max_metrics', 'max_metrics', 50)

    try:
        alarmed = set()
        queried = set()   # (namespace, metric) of Metrics Insights alarms: every dimension
        for page in cw.get_paginator('describe_alarms').paginate():
            for alarm in page.get('MetricAlarms', []):
                alarmed.add(_metric_key(alarm))
                for query in alarm.get('Metrics', []) or []:
                    metric = (query.get('MetricStat') or {}).get('Metric') or {}
                    alarmed.add(_metric_key(metric))
                    queried.update(_insights_metrics(query.get('Expression') or ''))

        for page in cw.get_paginator('list_metrics').paginate():
            for metric in page['Metrics']:
                if len(findings) >= max_metrics:
                    return findings
                if metric['Namespace'].startswith(_VENDED_PREFIXES):
                    continue  # published by an AWS service, not by you
                if _metric_key(metric) in alarmed:
                    continue  # each dimension combination is a separate billed metric
                if (metric['Namespace'], metric['MetricName']) in queried:
                    continue  # read by a Metrics Insights (SELECT) alarm
                dims = ','.join(f"{d['Name']}={d['Value']}" for d in metric.get('Dimensions', []))
                findings.append(Finding(
                    check_id="aws-cloudwatch-003", service="CloudWatch",
                    resource_id=f"{metric['Namespace']}/{metric['MetricName']}" + (f"[{dims}]" if dims else ''),
                    region=region, account_id=account_id,
                    issue="Custom metric published but not used by any alarm",
                    severity=Severity.LOW, finding_type=FindingType.COST,
                    risk="$0.30/mo per custom metric — check dashboards before you stop publishing it",
                    monthly_savings=0.30,
                    details={'dimensions': metric.get('Dimensions', [])},
                ))
    except Exception as _exc:
        handle_check_error(_exc)

    return findings


def _metric_key(metric):
    """(namespace, name, dimensions) identifying one billed custom metric."""
    dims = frozenset((d.get('Name'), d.get('Value')) for d in metric.get('Dimensions', []) or [])
    return (metric.get('Namespace'), metric.get('MetricName'), dims)


_INSIGHTS = re.compile(
    r'SELECT\s+\w+\(\s*(?:"([^"]+)"|([^")\s]+))\s*\)\s+FROM\s+'
    r'(?:SCHEMA\(\s*(?:"([^"]+)"|([^",)\s]+))\s*[,)]|"([^"]+)"|([^\s"]+))',
    re.IGNORECASE)


def _insights_metrics(expression: str):
    """(namespace, metric) pairs a Metrics Insights query reads:
    SELECT MAX(Latency) FROM SCHEMA(MyApp, Service) / FROM "MyApp"."""
    return {(m.group(3) or m.group(4) or m.group(5) or m.group(6), m.group(1) or m.group(2))
            for m in _INSIGHTS.finditer(expression)}
