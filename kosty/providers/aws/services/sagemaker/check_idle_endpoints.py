from datetime import datetime, timedelta, timezone
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.services.sagemaker._endpoints import (endpoint_config_variants, is_gpu_instance, is_idle_free,
                                                               variant_instance_types)
from kosty.providers.aws.cloudwatch_utils import metric_values, metric_window_days
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


def _idle_risk(instance_types: List[str], days: int, provisioned: bool = False) -> str:
    """Describe the cost of an idle endpoint without inventing a price.

    "GPU" appears only when a variant runs on a GPU family; no dollar figure is
    given because the price depends on instance type, count and region.
    """
    if any(is_gpu_instance(t) for t in instance_types):
        return (f"GPU instance billed 24/7 with no traffic in {days}d"
                + (" (and serverless provisioned concurrency)" if provisioned else ""))
    if instance_types:
        return (f"Instance billed 24/7 with no traffic in {days}d"
                + (" (and serverless provisioned concurrency)" if provisioned else ""))
    if provisioned:
        return f"Serverless provisioned concurrency billed 24/7 with no traffic in {days}d"
    return f"No traffic in {days}d"


@register_check(check_id="aws-sagemaker-001", service="SageMaker", provider="aws", finding_type=FindingType.COST, description="Find idle SageMaker endpoints (0 invocations)")
def check_idle_endpoints(session: 'boto3.Session', region: str, days=7, **kwargs) -> List[Finding]:
    """Flag InService endpoints with zero invocations over the last `days` days."""
    sm = session.client('sagemaker', region_name=region)
    cw = session.client('cloudwatch', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        end = datetime.now(timezone.utc)
        days = metric_window_days(days)   # at most the 455 days CloudWatch keeps
        start = end - timedelta(days=days)
        pages = sm.get_paginator('list_endpoints').paginate(StatusEquals='InService')
        endpoints = []
        for ep in (ep for page in pages for ep in page.get('Endpoints', [])):
            created = ep.get('CreationTime')
            if created is not None and (created if created.tzinfo else created.replace(tzinfo=timezone.utc)) > start:
                continue  # created inside the window: not idle, just new
            try:
                # Invocations is published per (EndpointName, VariantName);
                # CloudWatch needs the exact dimension set, so querying with
                # EndpointName alone returned no datapoints and every endpoint
                # looked idle.
                detail = sm.describe_endpoint(EndpointName=ep['EndpointName'])
            except Exception as _exc:
                handle_check_error(_exc)
                continue
            if detail.get('AsyncInferenceConfig'):
                continue  # async endpoints publish no Invocations metric: activity unknown
            # shadow variants run (and bill) their own instances too
            live = (detail.get('ProductionVariants') or []) + (detail.get('ShadowProductionVariants') or [])
            if live and all(v.get('CurrentInstanceCount') == 0 for v in live):
                continue  # scaled to zero (async / inference components): no idle cost
            variants = [v['VariantName'] for v in live if v.get('VariantName')] or ['AllTraffic']
            endpoints.append((ep, detail, variants))

        invocations = metric_values(cw, [((ep['EndpointName'], variant), 'AWS/SageMaker', 'Invocations',
                                          [{'Name': 'EndpointName', 'Value': ep['EndpointName']},
                                           {'Name': 'VariantName', 'Value': variant}])
                                         for ep, _detail, variants in endpoints for variant in variants],
                                    start, end, 86400, 'Sum') if endpoints else {}
        for ep, detail, variants in endpoints:
            try:
                if any((ep['EndpointName'], v) not in invocations for v in variants):
                    continue  # metric unknown (error recorded), not idle
                total = sum(sum(invocations[(ep['EndpointName'], v)]) for v in variants)
                if total == 0:
                    # Variants running 0 instances (scaled to zero) cost nothing idle:
                    # only the running ones are billed 24/7.
                    stopped = {v.get('VariantName') for v in (detail.get('ProductionVariants') or [])
                               + (detail.get('ShadowProductionVariants') or [])
                               if v.get('CurrentInstanceCount') == 0}
                    config_variants = [v for v in endpoint_config_variants(sm, detail) or []
                                       if v.get('VariantName') not in stopped]
                    if is_idle_free(config_variants):
                        continue  # serverless, no provisioned concurrency: no idle cost
                    itypes = list(dict.fromkeys(t for v in config_variants or [] for t in variant_instance_types(v)))
                    serverless = any((v.get('ServerlessConfig') or {}).get('ProvisionedConcurrency')
                                     for v in config_variants or [])
                    labels = itypes + (['serverless (provisioned concurrency)'] if serverless else [])
                    itype = ', '.join(labels) if labels else 'unknown'
                    findings.append(Finding(
                        check_id="aws-sagemaker-001", service="SageMaker",
                        resource_id=ep['EndpointName'], region=region, account_id=account_id,
                        issue=f"Idle endpoint ({itype}, 0 invocations in {days}d)",
                        severity=Severity.HIGH, finding_type=FindingType.COST,   # as idle EC2
                        risk=_idle_risk(itypes, days, provisioned=serverless),
                        arn=ep.get('EndpointArn', ''),
                        details={'instance_types': itypes},
                    ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
