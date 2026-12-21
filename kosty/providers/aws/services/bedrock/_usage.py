"""Is Bedrock / SageMaker used in a region? Shared by the account-level checks.

bedrock-001 (invocation logging), bedrock-003 (guardrails), bedrock-005 and
sagemaker-005 (VPC endpoints) describe the *account* in a region. Run in every
scanned region of an account that never uses the service there, they reported
HIGH / MEDIUM findings about nothing. They now report only where the service
shows activity. Unknown (an error reading the signals) counts as used, so a
failure never hides a finding.
"""

import threading
from typing import Dict, Tuple

from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.session_utils import _session_key

_CACHE: Dict[Tuple[str, str, str], bool] = {}
_LOCK = threading.Lock()


def _cached(session, region: str, service: str, probe) -> bool:
    key = _session_key(session)
    cache_key = (key, region, service) if key else None
    if cache_key is not None:
        with _LOCK:
            if cache_key in _CACHE:
                return _CACHE[cache_key]
    try:
        used = bool(probe())
    except Exception as exc:
        handle_check_error(exc)
        used = True
    if cache_key is not None:
        with _LOCK:
            _CACHE[cache_key] = used
    return used


def _has_endpoint(session, region: str, service: str) -> bool:
    """True unless botocore's endpoint data says *service* has no endpoint in *region*."""
    # every partition botocore knows (aws-eusc, aws-iso ... too, not only the
    # three partition_of names)
    try:
        partitions = list(session.get_available_partitions())
        for partition in partitions:
            regions = session.get_available_regions(service, partition_name=partition)
            if not isinstance(regions, (list, tuple)) or region in regions:
                return True
    except Exception:
        return True
    return not partitions


def bedrock_used(session, region: str) -> bool:
    """Model invocations in the last two weeks, custom models or provisioned throughput."""
    def probe():
        cw = session.client('cloudwatch', region_name=region)
        # ListMetrics returns the metrics that received data in the past two weeks.
        if cw.list_metrics(Namespace='AWS/Bedrock').get('Metrics'):
            return True
        bedrock = session.client('bedrock', region_name=region)
        try:
            return bool(bedrock.list_custom_models().get('modelSummaries')
                        or bedrock.list_provisioned_model_throughputs().get('provisionedModelSummaries'))
        except Exception as exc:
            # No Bedrock endpoint in this region (ap-east-1 ...): nothing can be
            # used there. A region that has one but did not answer is an error.
            if type(exc).__name__ == 'EndpointConnectionError' and not _has_endpoint(session, region, 'bedrock'):
                return False
            raise
    return _cached(session, region, 'bedrock', probe)


def sagemaker_used(session, region: str) -> bool:
    """Any endpoint, notebook instance, training job or Studio domain."""
    def probe():
        sm = session.client('sagemaker', region_name=region)
        return bool(sm.list_endpoints(MaxResults=1).get('Endpoints')
                    or sm.list_notebook_instances(MaxResults=1).get('NotebookInstances')
                    or sm.list_training_jobs(MaxResults=1).get('TrainingJobSummaries')
                    or sm.list_domains(MaxResults=1).get('Domains'))
    return _cached(session, region, 'sagemaker', probe)


def endpoint_service_names(region: str, service: str):
    """VPC endpoint service names in every partition (China uses cn.com.amazonaws), the
    FIPS endpoint service too: com.amazonaws.<region>.bedrock-runtime-fips (Bedrock User
    Guide, "Use interface VPC endpoints"), sagemaker.api-fips (PrivateLink Guide, "AWS
    services that integrate with AWS PrivateLink"). An account using only the FIPS one
    (GovCloud) was told it had none (lot 175)."""
    return [f'{prefix}.{region}.{name}' for name in (service, f'{service}-fips')
            for prefix in ('com.amazonaws', 'cn.com.amazonaws')]


# VpcEndpoint.State values (EC2 API Reference): Deleting, Deleted, Rejected, Failed and
# Expired carry no traffic. Available, Pending (being created), PendingAcceptance and
# Partial count, so does an endpoint without a state.
_GONE_STATES = frozenset({'deleting', 'deleted', 'rejected', 'failed', 'expired'})


def usable_endpoints(endpoints):
    """The VPC endpoints of a DescribeVpcEndpoints listing that can carry traffic: one that
    failed, was rejected or deleted is no endpoint (lot 175)."""
    return [e for e in endpoints if str(e.get('State', '')).lower() not in _GONE_STATES]


def clear_cache() -> None:
    with _LOCK:
        _CACHE.clear()
