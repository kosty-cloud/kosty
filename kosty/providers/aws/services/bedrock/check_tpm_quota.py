from datetime import datetime, timedelta, timezone
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-bedrock-009", service="Bedrock", provider="aws", finding_type=FindingType.COST, description="Check if TPM quota usage is above 80%")
def check_tpm_quota_high_usage(session: 'boto3.Session', region: str, threshold=80, **kwargs) -> List[Finding]:
    """Flag models approaching throttling limits."""
    sq = session.client('service-quotas', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        for page in sq.get_paginator('list_service_quotas').paginate(ServiceCode='bedrock'):
            for quota in page['Quotas']:
                name = quota.get('QuotaName', '').lower()
                if 'token' not in name or 'per minute' not in name:
                    continue  # tokens-per-day quotas are a different measure
                value = quota.get('Value', 0)
                usage = quota.get('UsageMetric', {})
                if not value or not usage:
                    continue
                statistic = usage.get('MetricStatisticRecommendation') or 'Sum'
                if statistic not in ('Sum', 'Maximum', 'Average', 'Minimum', 'SampleCount'):
                    statistic = 'Sum'
                start, end = _usage_window(datetime.now(timezone.utc))
                try:
                    cw = session.client('cloudwatch', region_name=region)
                    metrics = cw.get_metric_statistics(
                        Namespace=usage.get('MetricNamespace', ''),
                        MetricName=usage.get('MetricName', ''),
                        Dimensions=[{'Name': k, 'Value': v} for k, v in usage.get('MetricDimensions', {}).items()],
                        StartTime=start, EndTime=end, Period=60, Statistics=[statistic]
                    )
                    if metrics['Datapoints']:
                        # per-minute usage, aggregated as Service Quotas recommends
                        peak = max(dp[statistic] for dp in metrics['Datapoints'])
                        pct = (peak / value) * 100
                        if pct >= threshold:
                            findings.append(Finding(
                                check_id="aws-bedrock-009", service="Bedrock",
                                resource_id=quota['QuotaName'], region=region, account_id=account_id,
                                issue=f"TPM quota at {round(pct)}%",
                                severity=Severity.HIGH if pct >= 90 else Severity.MEDIUM,
                                finding_type=FindingType.COST,
                                risk="Approaching throttling — production requests will be rejected",
                            ))
                except Exception as _exc:
                    handle_check_error(_exc)
                    continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


def _usage_window(now):
    """The last 23 h 59 min, ending on a whole minute.

    GetMetricStatistics returns at most 1440 datapoints; CloudWatch rounds
    StartTime down to the minute, so now-24h..now at Period=60 asked for 1441
    and failed (InvalidParameterCombination): the check never fired.
    """
    end = now.replace(second=0, microsecond=0)
    return end - timedelta(minutes=1439), end
