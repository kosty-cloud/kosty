from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(
    check_id="aws-config-002",
    service="Config",
    provider="aws",
    finding_type=FindingType.SECURITY,
    description="Find AWS Config recorders not recording all resource types",
)
def check_recording_all(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag a recording Config recorder that covers only a subset of resources.

    A recorder whose ``recordingGroup.allSupported`` is false records only the
    listed resource types: changes to every other type are not tracked, a blind
    spot behind an apparently-healthy recorder. Only recorders that are actually
    recording are considered (config-001 reports the others). LOW.
    """
    config = session.client('config', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        recorders = config.describe_configuration_recorders()['ConfigurationRecorders']
        recording = {s['name'] for s in
                     config.describe_configuration_recorder_status()['ConfigurationRecordersStatus']
                     if s.get('recording')}
        for recorder in recorders:
            name = recorder.get('name')
            if name not in recording:
                continue  # not recording -> config-001's concern
            group = recorder.get('recordingGroup') or {}
            if group.get('allSupported'):
                continue
            findings.append(Finding(
                check_id="aws-config-002", service="Config",
                resource_id=name, region=region, account_id=account_id,
                issue="AWS Config recorder records only a subset of resource types (not all supported)",
                severity=Severity.LOW, finding_type=FindingType.SECURITY,
                risk="Changes to the un-recorded resource types are not tracked",
            ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
