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
# us-east-1) and the 10 free metrics global (Global-CW:MetricMonitorUsage, location
# "Any", "Monthly free usage of metrics"), and in an AWS Organization "AWS applies
# the free tier to the total usage across all accounts", not to each account
# (https://docs.aws.amazon.com/awsaccountbilling/latest/aboutv2/useconsolidatedbilling-effective.html):
# one region of one account cannot tell whether its metrics are the free ones.
METRIC_TIERS = ((10_000, 0.30), (250_000, 0.10), (1_000_000, 0.05), (None, 0.02))
FREE_METRICS = 10   # per AWS Organization (or standalone account), all regions together


@register_check(
    check_id="aws-cloudwatch-003",
    service="CloudWatch",
    provider="aws",
    finding_type=FindingType.COST,
    description="Find custom metrics that no alarm uses",
)
def check_unused_custom_metrics(session: 'boto3.Session', region: str, days=30, **kwargs) -> List[Finding]:
    """Flag billed custom metrics that no alarm uses.

    The metrics are listed with RecentlyActive=PT3H: those that received data in
    the past three hours, being published (and billed) now; the actionable
    question is whether anything consumes them. Metrics referenced by an alarm are kept;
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

        # ListMetrics without RecentlyActive returns every metric with data in the past
        # two weeks ("doesn't return information about metrics if those metrics haven't
        # reported data in the past two weeks",
        # https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_ListMetrics.html),
        # but CloudWatch bills a metric only in the hours it is sent ("charges are incurred
        # only when metrics are sent to CloudWatch in a given hour",
        # https://aws.amazon.com/cloudwatch/pricing/): a metric whose publisher stopped
        # days ago was reported at $0.30 and counted in the region's tiers. PT3H (the only
        # value) lists the metrics with data in the past three hours ("an approximation":
        # metrics last published up to 50 minutes earlier may come back, same page); a
        # metric sent less often (billed for the hours it is sent only) is listed only
        # within about three hours of one of its datapoints, so it comes and goes between
        # scans (the risk text says so). With it "a page of results can contain few or no metrics and
        # still include a NextToken" (RecentlyActive, same page): the paginator reads on
        # until no token is returned.
        for page in cw.get_paginator('list_metrics').paginate(RecentlyActive='PT3H'):
            for metric in page.get('Metrics', []):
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
    # region's last custom metric. An upper bound ("at most"): more metrics only
    # lower the price (the region's tiers also count detailed monitoring metrics,
    # AWS/EC2 ..., not told apart from basic ones, and, with consolidated billing,
    # the other accounts of an AWS Organization: "Volume discounts", same page), so a
    # count stopped early keeps it an upper bound, and so does the Free Tier: its 10
    # metrics are shared by every region of the account and every account of the
    # organization (audit 37: priced at each region's share of 10 free metrics per
    # account, 20 accounts of 10 unused metrics were $0.00 for $57.00 billed). Once the
    # Free Tier is used elsewhere, no j findings add up to more than deleting those j
    # saves (across a tier boundary deleting more saves more); where it is not, the
    # findings of a payer overstate by at most its 10 free metrics ($3.00/mo), which the
    # risk text says. At the lowest price, a lower bound ("at least": deleting several
    # can take some back to a higher tier).
    price = _metric_price(custom) if unused else 0.0
    lowest = price == METRIC_TIERS[-1][1]
    tiers = (f"CloudWatch bills ${METRIC_TIERS[0][1]:.2f}/mo per metric for the first {METRIC_TIERS[0][0]:,}"
             f" custom and detailed monitoring metrics of a region, ${METRIC_TIERS[1][1]:.2f} for the next"
             f" {METRIC_TIERS[1][0] - METRIC_TIERS[0][0]:,}, ${METRIC_TIERS[2][1]:.2f} for the next"
             f" {METRIC_TIERS[2][0] - METRIC_TIERS[1][0]:,} and ${METRIC_TIERS[3][1]:.2f} beyond;"
             f" this region lists {'' if complete else 'at least '}{custom:,} custom metrics"
             f" published in the past 3 hours{'' if complete else ' (the listing was not read to the end)'}")
    if not lowest:
        tiers += (": detailed monitoring metrics and, with consolidated billing, the other accounts of an"
                  " AWS Organization count in the region's tiers too, the saving may be lower")
    if price == METRIC_TIERS[0][1]:
        tiers += (f"; the Free Tier's {FREE_METRICS} metrics are shared by every region of the account and,"
                  f" with consolidated billing, every account of the AWS Organization: deleting metrics it"
                  f" covers saves nothing")
    bound = 'At least' if lowest else 'At most'
    risk = (f"{bound} ${price:.2f}/mo — check dashboards before you stop publishing it. {tiers}; a metric"
            f" sent less often than every 3 hours is listed only within about 3 hours of one of its datapoints")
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
