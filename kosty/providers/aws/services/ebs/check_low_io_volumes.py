from datetime import datetime, timedelta, timezone
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.core.tag_utils import excluded_by_tags
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from kosty.providers.aws.cloudwatch_utils import metric_values
from kosty.providers.aws.services._age import created_after
from kosty.core.config import resolve_threshold
from kosty.providers.aws.services._pricing import ADAPTIVE_EBS_TYPES
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-ebs-007", service="EBS", provider="aws", finding_type=FindingType.COST, description="Find volumes with very low I/O")
def check_low_io_volumes(session: 'boto3.Session', region: str, days=7, **kwargs) -> List[Finding]:
    """Flag in-use volumes barely doing any I/O — likely oversized.

    Average IOPS over the window (read + write operations / seconds) below the
    ``ebs_iops`` threshold (default 1). The 3.8 version compared 10 to IOPS
    per GB, so a 1 TB gp3 volume sustaining 3000 IOPS was "low I/O".
    """
    iops_threshold = resolve_threshold(kwargs, 'iops_threshold', 'ebs_iops', 1)
    ec2 = session.client('ec2', region_name=region)
    cw = session.client('cloudwatch', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        end = datetime.now(timezone.utc)
        start = end - timedelta(days=days)
        volumes = [v for v in iter_items(ec2, 'describe_volumes', 'Volumes', Filters=[{'Name': 'status', 'Values': ['in-use']}])
                   if not excluded_by_tags(v, kwargs) and not created_after(v.get('CreateTime'), start)]
        ops = metric_values(cw, [((v['VolumeId'], m), 'AWS/EBS', m, [{'Name': 'VolumeId', 'Value': v['VolumeId']}])
                                 for v in volumes for m in ('VolumeReadOps', 'VolumeWriteOps')],
                            start, end, 3600, 'Sum') if volumes else {}
        for vol in volumes:
            try:
                if any((vol['VolumeId'], m) not in ops for m in ('VolumeReadOps', 'VolumeWriteOps')):
                    continue  # metric unknown (error recorded), not low I/O
                total = (sum(ops.get((vol['VolumeId'], 'VolumeReadOps'), []))
                         + sum(ops.get((vol['VolumeId'], 'VolumeWriteOps'), [])))
                # total operations over the window / seconds = average IOPS
                iops = total / (days * 86400)
                if iops < iops_threshold:
                    findings.append(Finding(
                        check_id="aws-ebs-007", service="EBS",
                        resource_id=vol['VolumeId'], region=region, account_id=account_id,
                        issue=f"Low I/O volume ({iops:.2g} IOPS average over {days} days)",
                        severity=Severity.MEDIUM, finding_type=FindingType.COST,
                        risk=_low_io_advice(vol),
                    ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


def _low_io_advice(vol) -> str:
    """What can actually be done with a quiet volume.

    An EBS volume only grows (Elastic Volumes), and a snapshot restores at
    its size or larger: a smaller volume means copying the data to a new one.
    An Adaptive volume (gp3a, io2a) is billed for the data it holds and its
    provisioned IOPS (and gp3a throughput), not its size: a smaller copy saves nothing (EBS User
    Guide, "Amazon EBS General Purpose SSD volumes" / "Provisioned IOPS SSD volumes").
    st1 / sc1 (HDD) start at 125 GiB and cannot be boot volumes.
    """
    if vol.get('VolumeType') in ADAPTIVE_EBS_TYPES:
        # gp3a bills its provisioned throughput too; io2a's comes with its IOPS
        performance = "IOPS and throughput" if vol['VolumeType'] == 'gp3a' else "IOPS"
        advice = ("Little I/O: check its data is still needed. Adaptive volume: billed for the data it holds,"
                  " not its size (a smaller volume saves nothing; data deleted with TRIM stops being billed),"
                  f" and for its provisioned {performance}: lower them if they are not needed")
    else:
        advice = ("Little I/O: check its data is still needed. An EBS volume cannot shrink (a snapshot restores"
                  " at its size or larger): to make it smaller, copy the data to a new, smaller volume")
    if vol.get('VolumeType') not in ('st1', 'sc1') and (vol.get('Size') or 0) >= 125:
        advice += "; cold data costs less on sc1 / st1 (HDD), except a boot volume (not supported)"
    return advice + ". Volume of a stopped instance: see ec2-001"
