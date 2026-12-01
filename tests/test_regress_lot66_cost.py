"""Regression tests for lot 66 (3.13.1, 16th audit): cost findings."""

from datetime import datetime, timedelta, timezone

import pytest

from kosty.providers.aws.error_utils import collect_contained_errors
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS
from tests.test_regress_lot39_cost import _ec2

NOW = datetime.now(timezone.utc)


# --------------------------------------------------------------------------
# 1. ec2-002: the text does not promise a saving the note cancels
# --------------------------------------------------------------------------

@pytest.mark.parametrize("extra", [{"InstanceLifecycle": "capacity-block"},
                                   {"Placement": {"Tenancy": "host"}}])
def test_ec2_002_text_matches_a_zero_saving(extra):
    """Bug (lot 59): "its whole cost is saved" next to a Capacity Block / Dedicated
    Host note and a $0 saving."""
    [(_severity, saving, risk)] = _ec2("idle", "m5.large", **extra)
    assert saving == 0 and "whole cost is saved" not in risk


def test_ec2_002_plain_instance_still_says_whole_cost():
    [(_severity, saving, risk)] = _ec2("idle", "m5.large")
    assert saving > 0 and "whole cost is saved" in risk


# --------------------------------------------------------------------------
# 2. Db2 through AWS Marketplace keeps a licence note
# --------------------------------------------------------------------------

@pytest.mark.parametrize("engine", ["db2-se", "db2-ae"])
def test_db2_marketplace_licence_is_noted(engine):
    """Bug (lot 63): marketplace-license dropped the note; AWS bills the Db2
    Marketplace licence on top of the instance."""
    from kosty.providers.aws.services._pricing import engine_price_note
    assert "Marketplace" in engine_price_note(engine, "marketplace-license")


def test_db2_bring_your_own_licence_has_no_note():
    from kosty.providers.aws.services._pricing import engine_price_note
    assert engine_price_note("db2-se", "bring-your-own-license") == ""


# --------------------------------------------------------------------------
# 3. x8aedz sizes (large, xlarge, 3xlarge, 6xlarge, 12xlarge, 24xlarge)
# --------------------------------------------------------------------------

@pytest.mark.parametrize("instance_type,target", [
    ("x8aedz.3xlarge", "x8aedz.xlarge"), ("x8aedz.6xlarge", "x8aedz.3xlarge"),
    ("x8aedz.12xlarge", "x8aedz.6xlarge"), ("x8aedz.24xlarge", "x8aedz.12xlarge"),
])
def test_x8aedz_downsize_targets_exist(instance_type, target):
    from kosty.providers.aws.services._pricing import next_smaller_size
    assert next_smaller_size(instance_type) == target


# --------------------------------------------------------------------------
# 4. snapshots-001: an archived snapshot is full and priced alone
# --------------------------------------------------------------------------

def test_archived_snapshot_is_priced_as_a_full_snapshot():
    """Bug: an archived snapshot (converted to a full snapshot) was grouped with
    its volume's standard chain: $0, "incremental snapshot"."""
    from kosty.providers.aws.services.snapshots_svc.check_old_snapshots import check_old_snapshots
    aws = StubbedAWS()
    ec2 = aws.stub("ec2")
    ec2.add_response("describe_snapshots", {"Snapshots": [
        {"SnapshotId": "snap-arch", "VolumeId": "vol-1", "VolumeSize": 500, "StartTime": NOW - timedelta(days=300),
         "StorageTier": "archive"},
        {"SnapshotId": "snap-std", "VolumeId": "vol-1", "VolumeSize": 500, "StartTime": NOW - timedelta(days=60),
         "StorageTier": "standard"}]}, {"OwnerIds": [ACCOUNT_ID]})
    ec2.add_response("describe_images", {"Images": []}, {"Owners": ["self"], "IncludeDisabled": True})
    with aws:
        with collect_contained_errors("t", "us-east-1") as errors:
            findings = {f.resource_id: f for f in check_old_snapshots(session=aws.session, region=aws.region)}
    assert errors.messages == []
    assert findings["snap-arch"].monthly_savings == pytest.approx(500 * 0.0125)
    assert "Incremental" not in findings["snap-arch"].risk
