"""Offline tests for aws-ec2-001 savings: stopped instances bill EBS, not compute.

Driven by botocore Stubber on a real EC2 client (fake credentials, no network);
STS is stubbed for the account id lookup.
"""

import boto3
import pytest
from unittest.mock import MagicMock

from kosty.providers.aws import session_utils
from tests.aws_stubs import strict_clients, RecordingStubber

REGION = "us-east-1"
ACCOUNT_ID = "123456789012"
STOPPED_FILTER = {"Filters": [{"Name": "instance-state-name", "Values": ["stopped"]}]}


@pytest.fixture(autouse=True)
def _clear_account_cache():
    session_utils._cache.clear()
    yield
    session_utils._cache.clear()


def _client(service):
    return boto3.client(service, region_name=REGION,
                        aws_access_key_id="x", aws_secret_access_key="y")


def _session(clients):
    session = MagicMock()
    session.client.side_effect = strict_clients(clients)
    return session


def _sts():
    sts = _client("sts")
    stub = RecordingStubber(sts)
    stub.add_response("get_caller_identity", {"Account": ACCOUNT_ID, "UserId": "AIDA",
                                              "Arn": "arn:aws:iam::x:user/x"})
    return sts, stub


def _instances(block_devices):
    return {"Reservations": [{"Instances": [{
        "InstanceId": "i-0stopped",
        "InstanceType": "m5.xlarge",
        "StateTransitionReason": "User initiated (2025-01-01 10:00:00 GMT)",
        "BlockDeviceMappings": block_devices,
    }]}]}


def _mapping(volume_id):
    return {"DeviceName": "/dev/xvda", "Ebs": {"VolumeId": volume_id, "Status": "attached",
                                               "DeleteOnTermination": True}}


def test_stopped_instance_savings_is_ebs_cost():
    """A stopped m5.xlarge with one 100 GB gp3 volume saves the volume cost only."""
    from kosty.providers.aws.services.ec2.check_stopped_instances import check_stopped_instances
    from kosty.providers.aws.services._pricing import ec2_monthly

    ec2 = _client("ec2")
    ec2_stub = RecordingStubber(ec2)
    ec2_stub.add_response("describe_instances", _instances([_mapping("vol-0root")]), STOPPED_FILTER)
    ec2_stub.add_response(
        "describe_volumes",
        {"Volumes": [{"VolumeId": "vol-0root", "Size": 100, "VolumeType": "gp3"}]},
        {"VolumeIds": ["vol-0root"]},
    )
    sts, sts_stub = _sts()

    with ec2_stub, sts_stub:
        findings = check_stopped_instances(session=_session({"ec2": ec2, "sts": sts}), region=REGION)

    assert len(findings) == 1
    assert findings[0].monthly_savings == pytest.approx(100 * 0.08)  # gp3 per-type price
    assert findings[0].monthly_savings != ec2_monthly("m5.xlarge")
    assert findings[0].details["ebs_gb"] == 100
    ec2_stub.assert_no_pending_responses()


def test_stopped_instance_without_volumes_saves_nothing():
    """No attached EBS volume means no estimate: monthly_savings is 0.0."""
    from kosty.providers.aws.services.ec2.check_stopped_instances import check_stopped_instances

    ec2 = _client("ec2")
    ec2_stub = RecordingStubber(ec2)
    ec2_stub.add_response("describe_instances", _instances([]), STOPPED_FILTER)
    sts, sts_stub = _sts()

    with ec2_stub, sts_stub:
        findings = check_stopped_instances(session=_session({"ec2": ec2, "sts": sts}), region=REGION)

    assert len(findings) == 1
    assert findings[0].monthly_savings == 0.0


def test_stopped_instance_volume_lookup_failure_saves_nothing():
    """A failed describe_volumes keeps the finding with monthly_savings=0.0."""
    from kosty.providers.aws.services.ec2.check_stopped_instances import check_stopped_instances

    ec2 = _client("ec2")
    ec2_stub = RecordingStubber(ec2)
    ec2_stub.add_response("describe_instances", _instances([_mapping("vol-0gone")]), STOPPED_FILTER)
    ec2_stub.add_client_error("describe_volumes", service_error_code="InvalidVolume.NotFound",
                              http_status_code=400)
    sts, sts_stub = _sts()

    with ec2_stub, sts_stub:
        findings = check_stopped_instances(session=_session({"ec2": ec2, "sts": sts}), region=REGION)

    assert len(findings) == 1
    assert findings[0].monthly_savings == 0.0
