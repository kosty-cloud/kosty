"""Shared helpers for the SageMaker endpoint checks (no check registered here)."""

import re
from typing import List, Optional

from kosty.providers.aws.error_utils import handle_check_error

# NVIDIA GPU instance families on SageMaker are the ml.g* and ml.p* families
# (g4dn, g5, g6, g6e, g7, p3, p4d, p5, p6-b200, ...). Inferentia (inf*),
# Trainium (trn*) and Gaudi (dl1) accelerators are not GPUs.
_GPU_FAMILY_RE = re.compile(r'^ml\.[gp]\d')


def is_gpu_instance(instance_type: Optional[str]) -> bool:
    """Return True when a SageMaker instance type belongs to a GPU family."""
    return bool(instance_type) and bool(_GPU_FAMILY_RE.match(instance_type))


def endpoint_instance_types(sm, endpoint_detail: dict) -> List[str]:
    """Return the instance types of an endpoint's production variants.

    describe_endpoint does not return the instance type of a variant; it is
    in the endpoint configuration (describe_endpoint_config ->
    ProductionVariants[].InstanceType). Serverless variants have no instance
    type and are skipped. Returns [] when the lookup fails with a
    non-permission error; permission errors surface through handle_check_error.
    """
    config_name = endpoint_detail.get('EndpointConfigName')
    if not config_name:
        return []
    try:
        config = sm.describe_endpoint_config(EndpointConfigName=config_name)
    except Exception as _exc:
        handle_check_error(_exc)
        return []
    variants = (config.get('ProductionVariants') or []) + (config.get('ShadowProductionVariants') or [])
    # once each (a production and a shadow variant on the same type)
    return list(dict.fromkeys(itype for variant in variants for itype in variant_instance_types(variant)))


def variant_instance_types(variant):
    """Instance types of a production variant: InstanceType, or its InstancePools."""
    if variant.get('InstanceType'):
        return [variant['InstanceType']]
    return [pool['InstanceType'] for pool in variant.get('InstancePools') or [] if pool.get('InstanceType')]


def endpoint_config_variants(sm, endpoint_detail):
    """Production and shadow variants of the endpoint's configuration (both
    run billed instances), or None if unreadable."""
    config_name = endpoint_detail.get('EndpointConfigName')
    if not config_name:
        return None
    try:
        config = sm.describe_endpoint_config(EndpointConfigName=config_name)
        return (config.get('ProductionVariants') or []) + (config.get('ShadowProductionVariants') or [])
    except Exception as _exc:
        handle_check_error(_exc)
        return None


def is_idle_free(variants) -> bool:
    """True when every variant is serverless without provisioned concurrency.

    Such an endpoint bills per request only: idle, it costs nothing.
    """
    return bool(variants) and all(
        v.get('ServerlessConfig') and not v['ServerlessConfig'].get('ProvisionedConcurrency') for v in variants)
