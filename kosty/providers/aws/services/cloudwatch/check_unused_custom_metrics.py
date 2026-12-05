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

# CloudWatch bills custom and detailed monitoring metrics per metric-month: $0.30
# for the first 10,000 metrics, $0.10 for the next 240,000, $0.05 for the next
# 750,000, $0.02 over 1,000,000 ("Metric for the first 10000" ... "Metric for over
# 1000000"); the Free Tier covers 10 metrics
# (https://aws.amazon.com/cloudwatch/pricing/, US East prices). In the AWS price
# list the tiers are per region (usage type CW:MetricMonitorUsage, regionCode
# us-east-1) and the 10 free metrics per account (Global-CW:MetricMonitorUsage,
# location "Any", "Monthly free usage of metrics").
METRIC_TIERS = ((10_000, 0.30), (250_000, 0.10), (1_000_000, 0.05), (None, 0.02))
FREE_METRICS = 10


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
    the rest are reported, capped at ``max_metrics`` findings, each priced
    from the region's custom metric count (CloudWatch's price tiers). Dashboards
    are not inspected, so the risk text asks to check them before deleting.
    """
    cw = session.client('cloudwatch', region_name=region)
    account_id = get_account_id(session)
    findings = []

    # --max-metrics > kosty.yaml thresholds.max_metrics > 50 (the yaml value
    # used to override an explicit flag).
    max_metrics = resolve_threshold(kwargs, 'max_metrics', 'max_metrics', 50)

    unused = []
    custom = 0        # custom metrics of the region listed (used ones too: billed as well)
    complete = True   # False: the listing was not read to the end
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
                if metric['Namespace'].startswith(_VENDED_PREFIXES):
                    continue  # published by an AWS service, not by you
                custom += 1
                if len(unused) >= max_metrics:
                    continue  # counted (the price tier), not reported
                if _metric_key(metric) in alarmed:
                    continue  # each dimension combination is a separate billed metric
                if (metric['Namespace'], metric['MetricName']) in queried:
                    continue  # read by a Metrics Insights (SELECT) alarm
                unused.append(metric)
            if len(unused) >= max_metrics and page.get('NextToken'):
                complete = False   # max_metrics reached: the next pages are not read
                break
    except Exception as _exc:
        complete = False
        handle_check_error(_exc)

    # Each metric is priced at what deleting it alone saves: the price of the
    # region's last custom metric. An upper bound ("at most"): the region's tiers
    # also count detailed monitoring metrics (AWS/EC2 ..., not told apart from
    # basic ones) and, with consolidated billing, the other accounts of an AWS
    # Organization ("Volume discounts", https://docs.aws.amazon.com/
    # awsaccountbilling/latest/aboutv2/useconsolidatedbilling-effective.html):
    # more metrics only lower the price, so a count stopped early keeps it an
    # upper bound. At the lowest price, a lower bound ("at least": deleting
    # several can take some back to a higher tier).
    # Near the Free Tier the findings must not add up to more than deleting them
    # all saves (12 unused metrics of 12: $0.60, not 12 x $0.30): each is then
    # priced at its share of that saving, rounded down. Neither bound: the
    # account's other regions use free metrics too, which raises it, while
    # detailed monitoring metrics and other accounts billed together count in the
    # region's tiers, which lowers it ($0.10 or less beyond 10,000): "About".
    cents, free_tier = _unused_price(custom, len(unused)) if unused else (0, False)
    price = cents / 100
    lowest = price == METRIC_TIERS[-1][1]
    tiers = (f"CloudWatch bills ${METRIC_TIERS[0][1]:.2f}/mo per metric for the first {METRIC_TIERS[0][0]:,}"
             f" custom and detailed monitoring metrics of a region, ${METRIC_TIERS[1][1]:.2f} for the next"
             f" {METRIC_TIERS[1][0] - METRIC_TIERS[0][0]:,}, ${METRIC_TIERS[2][1]:.2f} for the next"
             f" {METRIC_TIERS[2][0] - METRIC_TIERS[1][0]:,} and ${METRIC_TIERS[3][1]:.2f} beyond;"
             f" the Free Tier's {FREE_METRICS} metrics are per account (all regions together);"
             f" this region lists {'' if complete else 'at least '}{custom:,} custom metrics"
             f"{'' if complete else ' (the listing was not read to the end)'}")
    if free_tier:
        shared = _bill_cents(custom) - _bill_cents(custom - len(unused))
        tiers += (f": the account's free tier covers part of these metrics: each is priced at its share of"
                  f" what deleting the {len(unused)} unused ones saves, ${shared / 100:.2f}/mo (metrics in the"
                  f" account's other regions use free tier metrics, which raises it, up to"
                  f" ${METRIC_TIERS[0][1]:.2f} each; detailed monitoring metrics and, with consolidated"
                  f" billing, the other accounts of an AWS Organization count in the region's tiers, which"
                  f" lowers it: beyond {METRIC_TIERS[0][0]:,} billed metrics it is ${METRIC_TIERS[1][1]:.2f}"
                  f" or less)")
    elif not lowest:
        tiers += (": detailed monitoring metrics and, with consolidated billing, the other accounts of an"
                  " AWS Organization count in the region's tiers too, the saving may be lower")
    bound = 'About' if free_tier else 'At least' if lowest else 'At most'
    risk = f"{bound} ${price:.2f}/mo — check dashboards before you stop publishing it. {tiers}"
    for metric in unused:
        dims = ','.join(f"{d['Name']}={d['Value']}" for d in metric.get('Dimensions', []))
        findings.append(Finding(
            check_id="aws-cloudwatch-003", service="CloudWatch",
            resource_id=f"{metric['Namespace']}/{metric['MetricName']}" + (f"[{dims}]" if dims else ''),
            region=region, account_id=account_id,
            issue="Custom metric published but not used by any alarm",
            severity=Severity.LOW, finding_type=FindingType.COST,
            risk=risk,
            monthly_savings=price,
            details={'dimensions': metric.get('Dimensions', [])},
        ))

    return findings


def _metric_price(count: int) -> float:
    """$ a month of the count-th billed metric (the tier it falls in)."""
    for limit, price in METRIC_TIERS:
        if limit is None or count <= limit:
            return price


def _bill_cents(count: int) -> int:
    """Cents a month for a region's count metrics, the Free Tier's 10 among them."""
    cents, low = 0, 0
    for limit, price in METRIC_TIERS:
        high = count if limit is None else min(count, limit)
        cents += round(price * 100) * max(0, high - max(low, FREE_METRICS))
        low = limit
    return cents


def _unused_price(count: int, unused: int):
    """(cents a month for each of the unused metrics among the region's count, whether
    the Free Tier sets it): the "deleted alone" price, capped by their share of what
    deleting all of them saves, rounded down. No j of them then add up to more than
    deleting those j saves, whatever j, also when the account's other regions use free
    metrics or the region has more metrics than counted within a tier (across a tier
    boundary more metrics lower the "deleted alone" price: an upper bound, "at most")."""
    alone = round(_metric_price(count) * 100)
    share = (_bill_cents(count) - _bill_cents(count - unused)) // unused
    return min(alone, share), share < alone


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
