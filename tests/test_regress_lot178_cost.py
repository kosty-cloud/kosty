"""Regression tests of lot 178 (audit 47, cost).

1. EBS Adaptive volumes (gp3a, io2a: billed for the storage they hold) and Multi-AZ
   volumes (multi-az-1) were priced at the gp2 / single-AZ rates by ebs_volume_monthly
   (ebs-001, ec2-001); ebs-007 advised copying an Adaptive volume to a smaller one;
2. RDS for PostgreSQL was priced at the MySQL rate with no note (rds-001 ... rds-004);
3. 122 current RDS classes (db.m7i, db.r8g, db.x2g ...) were unpriced, 12 mispriced by the
   family scaling;
4. s3-001 called a bucket holding only incomplete multipart uploads "Empty bucket".

Prices: AWS Price List, us-east-1, AmazonEC2 (2026-12-11) and AmazonRDS (2026-12-10) bulk
files; the EBS examples are those of https://aws.amazon.com/ebs/pricing/ (16, 17).
"""
from contextlib import ExitStack
from unittest.mock import MagicMock, patch

import botocore.session
import pytest

from kosty.providers.aws.error_utils import collect_contained_errors
from kosty.providers.aws.services import _pricing
from kosty.providers.aws.services._pricing import (HOURS_PER_MONTH, downsize, ebs_volume_monthly, rds_cluster_monthly,
                                                   rds_monthly)
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS
from tests.test_regress_lot22_cost import OLD

MAZ = {"ConfigurationType": "multi-az-1", "StandbyAvailabilityZones": [{"AvailabilityZone": "us-east-1b"}]}
# botocore 1.43.1 (the minimum) has no Volume.MultiAvailabilityZoneConfiguration: the
# parser drops it, the Stubber refuses it
HAS_MULTI_AZ = "MultiAvailabilityZoneConfiguration" in (
    botocore.session.get_session().get_service_model("ec2").shape_for("Volume").members)


# --------------------------------------------------------------------------
# 1. EBS: Adaptive and Multi-AZ volumes
# --------------------------------------------------------------------------

@pytest.mark.parametrize("volume,monthly", [
    # gp3a: every provisioned IOPS ($0.005) and MiB/s ($0.04) billed, no free baseline;
    # the storage (consumed GB) is not known: not included
    ({"VolumeType": "gp3a", "Size": 1000, "Iops": 3000, "Throughput": 125}, 20.0),
    ({"VolumeType": "gp3a", "Size": 2000, "Iops": 10000, "Throughput": 500}, 70.0),
    ({"VolumeType": "gp3a", "Size": 100, "Iops": 1000}, 10.0),          # no Throughput: the 125 MiB/s minimum
    # io2a: provisioned IOPS in io2's tiers ($0.065 / $0.0455 / $0.03185)
    ({"VolumeType": "io2a", "Size": 1000, "Iops": 20000}, 1300.0),
    ({"VolumeType": "io2a", "Size": 20000, "Iops": 40000}, 2444.0),     # pricing example 15: 2080 + 364
    ({"VolumeType": "io2a", "Size": 1000, "Iops": 100000}, 4682.6),     # 2080 + 1456 + 36000 x 0.03185
    ({"VolumeType": "io2a", "Size": 1000}, 0.0),
    # Multi-AZ: pricing examples 16 (gp3) and 17 (io2)
    ({"VolumeType": "gp3", "Size": 1024, "Iops": 10000, "Throughput": 500,
      "MultiAvailabilityZoneConfiguration": MAZ}, 263.84),
    ({"VolumeType": "gp3", "Size": 1000, "Iops": 3000, "Throughput": 125,
      "MultiAvailabilityZoneConfiguration": MAZ}, 160.0),
    ({"VolumeType": "gp3", "Size": 1000, "MultiAvailabilityZoneConfiguration": MAZ}, 160.0),
    ({"VolumeType": "io2", "Size": 1024, "Iops": 100000, "MultiAvailabilityZoneConfiguration": MAZ}, 9621.2),
    ({"VolumeType": "io2", "Size": 1000, "Iops": 20000, "MultiAvailabilityZoneConfiguration": MAZ}, 2850.0),
    ({"VolumeType": "io2", "Size": 1000, "Iops": 50000, "MultiAvailabilityZoneConfiguration": MAZ}, 6048.0),
    # neighbours: single-AZ volumes (and botocore 1.43.1, which drops the Multi-AZ field)
    ({"VolumeType": "gp3", "Size": 1000, "Iops": 3000, "Throughput": 125}, 80.0),
    ({"VolumeType": "gp3", "Size": 1024, "Iops": 10000, "Throughput": 500}, 131.92),
    ({"VolumeType": "io2", "Size": 1000, "Iops": 20000}, 1425.0),
    ({"VolumeType": "io2", "Size": 4000, "Iops": 256000}, 10151.2),     # tier 3 is $0.03185, not $0.032
    ({"VolumeType": "io1", "Size": 1000, "Iops": 20000}, 1425.0),
    ({"VolumeType": "gp2", "Size": 100}, 10.0),
    ({"VolumeType": "st1", "Size": 1000}, 45.0),
    ({"Size": 100}, 10.0),
    ({"VolumeType": "gp3", "Size": 1000, "MultiAvailabilityZoneConfiguration": None}, 80.0),
    ({"VolumeType": "gp3", "Size": 1000, "MultiAvailabilityZoneConfiguration": {}}, 80.0),
    ({"VolumeType": "gp3", "Size": 1000, "MultiAvailabilityZoneConfiguration": {"ConfigurationType": "x"}}, 80.0),
    # a Multi-AZ volume of a type without Multi-AZ prices: the single-AZ price
    ({"VolumeType": "gp2", "Size": 100, "MultiAvailabilityZoneConfiguration": MAZ}, 10.0),
], ids=lambda v: str(v) if not isinstance(v, dict) else
    f"{v.get('VolumeType')}-{v.get('Size')}-{v.get('Iops')}-{bool(v.get('MultiAvailabilityZoneConfiguration'))}")
def test_ebs_volume_monthly(volume, monthly):
    """Bug: gp3a / io2a priced at $0.10 per provisioned GB, io2a IOPS unbilled; Multi-AZ gp3 /
    io2 at the single-AZ rates (half)."""
    assert ebs_volume_monthly(volume) == monthly


@pytest.mark.parametrize("vtype", ["gp3a", "io2a"])
def test_adaptive_storage_note(vtype):
    note = _pricing.adaptive_storage_note({"VolumeType": vtype, "Size": 1000})
    assert note == (f"{vtype} Adaptive volume: the data it holds is billed too, not included"
                    " (DescribeVolumes gives only its provisioned size)")


@pytest.mark.parametrize("volume", [{"VolumeType": "gp3"}, {"VolumeType": "io2"}, {"VolumeType": "gp2"}, {},
                                    None, {"VolumeType": "gp3", "MultiAvailabilityZoneConfiguration": MAZ}])
def test_no_adaptive_note_for_other_volumes(volume):
    assert _pricing.adaptive_storage_note(volume) == ""


def _orphans(*volumes):
    from kosty.providers.aws.services.ebs.check_orphan_volumes import check_orphan_volumes
    aws = StubbedAWS()
    aws.stub("ec2").add_response("describe_volumes", {"Volumes": [
        dict({"State": "available", "CreateTime": OLD, "AvailabilityZone": "us-east-1a"}, **v) for v in volumes]},
        {"Filters": [{"Name": "status", "Values": ["available"]}]})
    with aws, collect_contained_errors("aws-ebs-001", "us-east-1") as errors:
        findings = check_orphan_volumes(session=aws.session, region=aws.region)
    assert errors.messages == []
    return {f.resource_id: (f.monthly_savings, f.risk) for f in findings}


def test_ebs_001_adaptive_volumes():
    """Repro of audit 47: a detached 1000 GiB gp3a was "$100.00/mo wasted" ($0.10 per
    provisioned GB); io2a with 20,000 IOPS $100.00 (IOPS unbilled)."""
    found = _orphans({"VolumeId": "vol-gp3a", "Size": 1000, "VolumeType": "gp3a", "Iops": 3000, "Throughput": 125},
                     {"VolumeId": "vol-io2a", "Size": 1000, "VolumeType": "io2a", "Iops": 20000},
                     {"VolumeId": "vol-gp3", "Size": 1000, "VolumeType": "gp3", "Iops": 3000, "Throughput": 125})
    assert found == {
        "vol-gp3a": (20.0, "~$20.00/mo wasted (gp3a Adaptive volume: the data it holds is billed too, not included"
                           " (DescribeVolumes gives only its provisioned size))"),
        "vol-io2a": (1300.0, "~$1300.00/mo wasted (io2a Adaptive volume: the data it holds is billed too, not"
                             " included (DescribeVolumes gives only its provisioned size))"),
        "vol-gp3": (80.0, "~$80.00/mo wasted")}


@pytest.mark.skipif(not HAS_MULTI_AZ, reason="botocore without Volume.MultiAvailabilityZoneConfiguration")
def test_ebs_001_multi_az_volumes():
    found = _orphans({"VolumeId": "vol-maz", "Size": 1000, "VolumeType": "gp3", "Iops": 3000, "Throughput": 125,
                      "MultiAvailabilityZoneConfiguration": MAZ},
                     {"VolumeId": "vol-io2maz", "Size": 1000, "VolumeType": "io2", "Iops": 20000,
                      "MultiAvailabilityZoneConfiguration": MAZ})
    assert found == {"vol-maz": (160.0, "~$160.00/mo wasted"), "vol-io2maz": (2850.0, "~$2850.00/mo wasted")}


def test_ec2_001_names_the_adaptive_volumes():
    from tests.test_regress_lot128_cost import _stopped, _volume
    adaptive = dict(_volume("vol-a", {"InstanceId": "i-stopped"}, size=1000, vtype="gp3a", iops=3000), Throughput=125)
    io2a = _volume("vol-b", {"InstanceId": "i-stopped"}, size=100, vtype="io2a", iops=1000)
    plain = _volume("vol-c", {"InstanceId": "i-stopped"}, size=100, vtype="gp3", iops=3000)
    finding = _stopped(adaptive, io2a, plain)
    assert finding.details["priced_volumes"] == {"vol-a": 20.0, "vol-b": 65.0, "vol-c": 8.0}
    assert finding.monthly_savings == 93.0
    assert finding.risk == ("EBS volumes still billed while instance is stopped (vol-a: gp3a Adaptive volume, "
                            "vol-b: io2a Adaptive volume: the data they hold is billed too, not included)")


def test_ec2_001_one_adaptive_volume_next_to_a_shared_one():
    from tests.test_regress_lot128_cost import _stopped, _volume
    adaptive = _volume("vol-a", {"InstanceId": "i-stopped"}, size=1000, vtype="io2a", iops=1000)
    shared = _volume("vol-s", {"InstanceId": "i-stopped"}, {"InstanceId": "i-run"}, vtype="gp3a", iops=3000)
    finding = _stopped(adaptive, shared)
    assert finding.details["priced_volumes"] == {"vol-a": 65.0}
    # the shared Adaptive volume is not priced: no storage note for it
    assert finding.risk == ("EBS volumes still billed while instance is stopped (vol-s also attached to i-run: "
                            "not counted, billed as long as the other instance uses it) (vol-a: io2a Adaptive "
                            "volume: the data it holds is billed too, not included)")


def test_ec2_001_without_adaptive_volume_unchanged():
    from tests.test_regress_lot128_cost import _stopped, _volume
    finding = _stopped(_volume("vol-c", {"InstanceId": "i-stopped"}, size=100, vtype="gp3", iops=3000))
    assert finding.risk == "EBS volumes still billed while instance is stopped"


@pytest.mark.parametrize("vtype,performance", [("gp3a", "IOPS and throughput"), ("io2a", "IOPS")])
def test_ebs_007_no_smaller_copy_for_adaptive_volumes(vtype, performance):
    """Bug: "to make it smaller, copy the data to a new, smaller volume": an Adaptive volume is
    billed for the data it holds, not its size (gp3a for its provisioned throughput too, review)."""
    from tests.test_regress_lot135_cost import _ebs_007
    risk = _ebs_007(vtype, 500)
    assert risk == ("Little I/O: check its data is still needed. Adaptive volume: billed for the data it holds,"
                    " not its size (a smaller volume saves nothing; data deleted with TRIM stops being billed),"
                    f" and for its provisioned {performance}: lower them if they are not needed; cold data costs less"
                    " on sc1 / st1 (HDD), except a boot volume (not supported). Volume of a stopped instance:"
                    " see ec2-001")


@pytest.mark.parametrize("vtype", ["gp3", "io2", "gp2"])
def test_ebs_007_other_volumes_keep_the_copy_advice(vtype):
    from tests.test_regress_lot135_cost import _ebs_007
    risk = _ebs_007(vtype, 500)
    assert "copy the data to a new, smaller volume" in risk and "Adaptive" not in risk


def test_ebs_007_small_adaptive_volume_gets_no_hdd_advice():
    from kosty.providers.aws.services.ebs.check_low_io_volumes import _low_io_advice
    risk = _low_io_advice({"VolumeType": "gp3a", "Size": 100})
    assert "HDD" not in risk and "Adaptive volume" in risk and "smaller volume saves nothing" in risk


# --------------------------------------------------------------------------
# 2-3. RDS: PostgreSQL prices, every class of the price list
# --------------------------------------------------------------------------

# AmazonRDS us-east-1 bulk file (2026-12-10), OnDemand, Single-AZ, "No license required":
# class, MySQL $/hour, PostgreSQL $/hour (MariaDB = MySQL for every class it has)
SINGLE_AZ = """
db.m1.small 0.055 0.06 | db.m1.medium 0.115 0.12 | db.m1.large 0.23 0.245 | db.m1.xlarge 0.465 0.49
db.m2.xlarge 0.33 0.345 | db.m2.2xlarge 0.66 0.69 | db.m2.4xlarge 1.32 1.39 | db.m3.medium 0.09 0.095
db.m3.large 0.185 0.195 | db.m3.xlarge 0.37 0.39 | db.m3.2xlarge 0.74 0.775 | db.m4.large 0.175 0.182
db.m4.xlarge 0.35 0.365 | db.m4.2xlarge 0.7 0.73 | db.m4.4xlarge 1.401 1.461 | db.m4.10xlarge 3.502 3.654
db.m4.16xlarge 5.6 5.844 | db.m5.large 0.171 0.178 | db.m5.xlarge 0.342 0.356 | db.m5.2xlarge 0.684 0.712
db.m5.4xlarge 1.368 1.424 | db.m5.8xlarge 2.74 2.848 | db.m5.12xlarge 4.104 4.272
db.m5.16xlarge 5.47 5.696 | db.m5.24xlarge 8.208 8.544 | db.m5d.large 0.21 0.21 | db.m5d.xlarge 0.419 0.419
db.m5d.2xlarge 0.838 0.838 | db.m5d.4xlarge 1.676 1.676 | db.m5d.8xlarge 3.352 3.352
db.m5d.12xlarge 5.028 5.028 | db.m5d.16xlarge 6.705 6.705 | db.m5d.24xlarge 10.057 10.057
db.m6g.large 0.152 0.159 | db.m6g.xlarge 0.304 0.318 | db.m6g.2xlarge 0.608 0.636
db.m6g.4xlarge 1.216 1.272 | db.m6g.8xlarge 2.432 2.544 | db.m6g.12xlarge 3.648 3.816
db.m6g.16xlarge 4.864 5.088 | db.m6gd.large 0.187 0.187 | db.m6gd.xlarge 0.373 0.373
db.m6gd.2xlarge 0.747 0.747 | db.m6gd.4xlarge 1.493 1.493 | db.m6gd.8xlarge 2.987 2.987
db.m6gd.12xlarge 4.48 4.48 | db.m6gd.16xlarge 5.973 5.973 | db.m6i.large 0.171 0.178
db.m6i.xlarge 0.342 0.356 | db.m6i.2xlarge 0.684 0.712 | db.m6i.4xlarge 1.368 1.424
db.m6i.8xlarge 2.736 2.848 | db.m6i.12xlarge 4.104 4.272 | db.m6i.16xlarge 5.472 5.696
db.m6i.24xlarge 8.208 8.544 | db.m6i.32xlarge 10.944 11.392 | db.m6id.large 0.224 0.224
db.m6id.xlarge 0.448 0.448 | db.m6id.2xlarge 0.897 0.897 | db.m6id.4xlarge 1.794 1.794
db.m6id.8xlarge 3.587 3.587 | db.m6id.12xlarge 5.381 5.381 | db.m6id.16xlarge 7.174 7.174
db.m6id.24xlarge 10.761 10.761 | db.m6id.32xlarge 14.349 14.349 | db.m6idn.large 0.295 0.295
db.m6idn.xlarge 0.59 0.59 | db.m6idn.2xlarge 1.18 1.18 | db.m6idn.4xlarge 2.36 2.36
db.m6idn.8xlarge 4.72 4.72 | db.m6idn.12xlarge 7.08 7.08 | db.m6idn.16xlarge 9.44 9.44
db.m6idn.24xlarge 14.16 14.16 | db.m6idn.32xlarge 18.88 18.88 | db.m6in.large 0.258 0.258
db.m6in.xlarge 0.516 0.516 | db.m6in.2xlarge 1.033 1.033 | db.m6in.4xlarge 2.066 2.066
db.m6in.8xlarge 4.131 4.131 | db.m6in.12xlarge 6.197 6.197 | db.m6in.16xlarge 8.262 8.262
db.m6in.24xlarge 12.394 12.394 | db.m6in.32xlarge 16.525 16.525 | db.m7g.large 0.168 0.168
db.m7g.xlarge 0.337 0.337 | db.m7g.2xlarge 0.674 0.674 | db.m7g.4xlarge 1.348 1.348
db.m7g.8xlarge 2.696 2.696 | db.m7g.12xlarge 4.044 4.044 | db.m7g.16xlarge 5.392 5.392
db.m7i.large 0.178 0.178 | db.m7i.xlarge 0.356 0.356 | db.m7i.2xlarge 0.712 0.712
db.m7i.4xlarge 1.424 1.424 | db.m7i.8xlarge 2.848 2.848 | db.m7i.12xlarge 4.272 4.272
db.m7i.16xlarge 5.696 5.696 | db.m7i.24xlarge 8.544 8.544 | db.m7i.48xlarge 17.088 17.088
db.m8a.large 0.2149 0.2149 | db.m8a.xlarge 0.4298 0.4298 | db.m8a.2xlarge 0.8596 0.8596
db.m8a.4xlarge 1.7192 1.7192 | db.m8a.8xlarge 3.4384 3.4384 | db.m8a.12xlarge 5.1576 5.1576
db.m8a.16xlarge 6.8768 6.8768 | db.m8a.24xlarge 10.3152 10.3152 | db.m8a.48xlarge 20.6304 20.6304
db.m8g.large 0.168 0.168 | db.m8g.xlarge 0.336 0.336 | db.m8g.2xlarge 0.672 0.672
db.m8g.4xlarge 1.344 1.344 | db.m8g.8xlarge 2.688 2.688 | db.m8g.12xlarge 4.032 4.032
db.m8g.16xlarge 5.376 5.376 | db.m8g.24xlarge 8.064 8.064 | db.m8g.48xlarge 16.128 16.128
db.m8gd.large 0.1976 0.1976 | db.m8gd.xlarge 0.3952 0.3952 | db.m8gd.2xlarge 0.7904 0.7904
db.m8gd.4xlarge 1.5808 1.5808 | db.m8gd.8xlarge 3.1616 3.1616 | db.m8gd.12xlarge 4.7424 4.7424
db.m8gd.16xlarge 6.3232 6.3232 | db.m8gd.24xlarge 9.4848 9.4848 | db.m8gd.48xlarge 18.9696 18.9696
db.m9g.large 0.183 0.183 | db.m9g.xlarge 0.366 0.366 | db.m9g.2xlarge 0.732 0.732
db.m9g.4xlarge 1.465 1.465 | db.m9g.8xlarge 2.93 2.93 | db.m9g.12xlarge 4.395 4.395
db.m9g.16xlarge 5.86 5.86 | db.m9g.24xlarge 8.79 8.79 | db.m9g.48xlarge 17.58 17.58 | db.r3.large 0.24 0.25
db.r3.xlarge 0.475 0.5 | db.r3.2xlarge 0.945 0.995 | db.r3.4xlarge 1.89 1.99 | db.r3.8xlarge 3.78 3.98
db.r4.large 0.24 0.25 | db.r4.xlarge 0.48 0.5 | db.r4.2xlarge 0.96 1.0 | db.r4.4xlarge 1.92 2.0
db.r4.8xlarge 3.84 4.0 | db.r4.16xlarge 7.68 8.0 | db.r5.large 0.24 0.25 | db.r5.xlarge 0.48 0.5
db.r5.2xlarge 0.96 1.0 | db.r5.4xlarge 1.92 2.0 | db.r5.8xlarge 3.84 4.0 | db.r5.12xlarge 5.76 6.0
db.r5.16xlarge 7.68 8.0 | db.r5.24xlarge 11.52 12.0 | db.r5b.large 0.296 0.296 | db.r5b.xlarge 0.592 0.592
db.r5b.2xlarge 1.184 1.184 | db.r5b.4xlarge 2.368 2.368 | db.r5b.8xlarge 4.736 4.736
db.r5b.12xlarge 7.104 7.104 | db.r5b.16xlarge 9.472 9.472 | db.r5b.24xlarge 14.208 14.208
db.r5d.large 0.286 0.286 | db.r5d.xlarge 0.571 0.571 | db.r5d.2xlarge 1.143 1.143
db.r5d.4xlarge 2.286 2.286 | db.r5d.8xlarge 4.571 4.571 | db.r5d.12xlarge 6.857 6.857
db.r5d.16xlarge 9.143 9.143 | db.r5d.24xlarge 13.714 13.714 | db.r6g.large 0.215 0.225
db.r6g.xlarge 0.43 0.45 | db.r6g.2xlarge 0.859 0.899 | db.r6g.4xlarge 1.718 1.798
db.r6g.8xlarge 3.437 3.597 | db.r6g.12xlarge 5.155 5.395 | db.r6g.16xlarge 6.874 7.194
db.r6gd.large 0.257 0.257 | db.r6gd.xlarge 0.514 0.514 | db.r6gd.2xlarge 1.029 1.029
db.r6gd.4xlarge 2.057 2.057 | db.r6gd.8xlarge 4.114 4.114 | db.r6gd.12xlarge 6.171 6.171
db.r6gd.16xlarge 8.229 8.229 | db.r6i.large 0.24 0.25 | db.r6i.xlarge 0.48 0.5 | db.r6i.2xlarge 0.96 1.0
db.r6i.4xlarge 1.92 2.0 | db.r6i.8xlarge 3.84 4.0 | db.r6i.12xlarge 5.76 6.0 | db.r6i.16xlarge 7.68 8.0
db.r6i.24xlarge 11.52 12.0 | db.r6i.32xlarge 15.36 16.0 | db.r6id.large 0.298 0.298
db.r6id.xlarge 0.596 0.596 | db.r6id.2xlarge 1.193 1.193 | db.r6id.4xlarge 2.386 2.386
db.r6id.8xlarge 4.771 4.771 | db.r6id.12xlarge 7.157 7.157 | db.r6id.16xlarge 9.543 9.543
db.r6id.24xlarge 14.314 14.314 | db.r6id.32xlarge 19.086 19.086 | db.r6idn.large 0.388 0.388
db.r6idn.xlarge 0.775 0.775 | db.r6idn.2xlarge 1.551 1.551 | db.r6idn.4xlarge 3.101 3.101
db.r6idn.8xlarge 6.203 6.203 | db.r6idn.12xlarge 9.304 9.304 | db.r6idn.16xlarge 12.405 12.405
db.r6idn.24xlarge 18.608 18.608 | db.r6idn.32xlarge 24.81 24.81 | db.r6in.large 0.346 0.346
db.r6in.xlarge 0.692 0.692 | db.r6in.2xlarge 1.384 1.384 | db.r6in.4xlarge 2.767 2.767
db.r6in.8xlarge 5.534 5.534 | db.r6in.12xlarge 8.302 8.302 | db.r6in.16xlarge 11.069 11.069
db.r6in.24xlarge 16.603 16.603 | db.r6in.32xlarge 22.138 22.138 | db.r7g.large 0.239 0.239
db.r7g.xlarge 0.478 0.478 | db.r7g.2xlarge 0.956 0.956 | db.r7g.4xlarge 1.913 1.913
db.r7g.8xlarge 3.825 3.825 | db.r7g.12xlarge 5.738 5.738 | db.r7g.16xlarge 7.65 7.65
db.r7i.large 0.25 0.25 | db.r7i.xlarge 0.5 0.5 | db.r7i.2xlarge 1.0 1.0 | db.r7i.4xlarge 2.0 2.0
db.r7i.8xlarge 4.0 4.0 | db.r7i.12xlarge 6.0 6.0 | db.r7i.16xlarge 8.0 8.0 | db.r7i.24xlarge 12.0 12.0
db.r7i.48xlarge 24.0 24.0 | db.r8a.large 0.3019 0.3019 | db.r8a.xlarge 0.6038 0.6038
db.r8a.2xlarge 1.2076 1.2076 | db.r8a.4xlarge 2.4152 2.4152 | db.r8a.8xlarge 4.8304 4.8304
db.r8a.12xlarge 7.2456 7.2456 | db.r8a.16xlarge 9.6608 9.6608 | db.r8a.24xlarge 14.4912 14.4912
db.r8a.48xlarge 28.9824 28.9824 | db.r8g.large 0.239 0.239 | db.r8g.xlarge 0.478 0.478
db.r8g.2xlarge 0.956 0.956 | db.r8g.4xlarge 1.912 1.912 | db.r8g.8xlarge 3.824 3.824
db.r8g.12xlarge 5.736 5.736 | db.r8g.16xlarge 7.648 7.648 | db.r8g.24xlarge 11.472 11.472
db.r8g.48xlarge 22.944 22.944 | db.r8gd.large 0.273 0.273 | db.r8gd.xlarge 0.546 0.546
db.r8gd.2xlarge 1.092 1.092 | db.r8gd.4xlarge 2.184 2.184 | db.r8gd.8xlarge 4.368 4.368
db.r8gd.12xlarge 6.552 6.552 | db.r8gd.16xlarge 8.736 8.736 | db.r8gd.24xlarge 13.104 13.104
db.r8gd.48xlarge 26.208 26.208 | db.r9g.large 0.2402 0.2402 | db.r9g.xlarge 0.4804 0.4804
db.r9g.2xlarge 0.9608 0.9608 | db.r9g.4xlarge 1.9216 1.9216 | db.r9g.8xlarge 3.8432 3.8432
db.r9g.12xlarge 5.7648 5.7648 | db.r9g.16xlarge 7.6864 7.6864 | db.r9g.24xlarge 11.5296 11.5296
db.r9g.48xlarge 23.0592 23.0592 | db.t1.micro 0.025 0.026 | db.t2.micro 0.017 0.018
db.t2.small 0.034 0.036 | db.t2.medium 0.068 0.073 | db.t2.large 0.136 0.145 | db.t2.xlarge 0.272 0.29
db.t2.2xlarge 0.544 0.58 | db.t3.micro 0.017 0.018 | db.t3.small 0.034 0.036 | db.t3.medium 0.068 0.072
db.t3.large 0.136 0.145 | db.t3.xlarge 0.272 0.29 | db.t3.2xlarge 0.544 0.579 | db.t4g.micro 0.016 0.016
db.t4g.small 0.032 0.032 | db.t4g.medium 0.065 0.065 | db.t4g.large 0.129 0.129 | db.t4g.xlarge 0.258 0.258
db.t4g.2xlarge 0.517 0.517 | db.x2g.large 0.326 0.326 | db.x2g.xlarge 0.652 0.652
db.x2g.2xlarge 1.304 1.304 | db.x2g.4xlarge 2.608 2.608 | db.x2g.8xlarge 5.216 5.216
db.x2g.12xlarge 7.824 7.824 | db.x2g.16xlarge 10.432 10.432 | db.x2iedn.xlarge 1.902 1.902
db.x2iedn.2xlarge 3.804 3.804 | db.x2iedn.4xlarge 7.608 7.608 | db.x2iedn.8xlarge 15.216 15.216
db.x2iedn.16xlarge 30.432 30.432 | db.x2iedn.24xlarge 45.648 45.648 | db.x2iedn.32xlarge 60.864 60.864
"""
# Multi-AZ (readable standbys), MySQL = PostgreSQL: class, $/hour for the cluster
CLUSTER = """
db.c6gd.12xlarge 11.448 | db.c6gd.16xlarge 15.264 | db.c6gd.2xlarge 1.908 | db.c6gd.4xlarge 3.816
db.c6gd.8xlarge 7.632 | db.c6gd.large 0.477 | db.c6gd.medium 0.2385 | db.c6gd.xlarge 0.954
db.m5d.12xlarge 14.04 | db.m5d.16xlarge 18.72 | db.m5d.24xlarge 28.08 | db.m5d.2xlarge 2.34
db.m5d.4xlarge 4.68 | db.m5d.8xlarge 9.36 | db.m5d.large 0.585 | db.m5d.xlarge 1.17
db.m6gd.12xlarge 12.528 | db.m6gd.16xlarge 16.704 | db.m6gd.2xlarge 2.088 | db.m6gd.4xlarge 4.176
db.m6gd.8xlarge 8.352 | db.m6gd.large 0.522 | db.m6gd.xlarge 1.044 | db.m6id.12xlarge 16.142
db.m6id.16xlarge 21.523 | db.m6id.24xlarge 32.284 | db.m6id.2xlarge 2.69 | db.m6id.32xlarge 43.046
db.m6id.4xlarge 5.381 | db.m6id.8xlarge 10.761 | db.m6id.large 0.673 | db.m6id.xlarge 1.345
db.m6idn.12xlarge 21.24 | db.m6idn.16xlarge 28.32 | db.m6idn.24xlarge 42.48 | db.m6idn.2xlarge 3.54
db.m6idn.32xlarge 56.64 | db.m6idn.4xlarge 7.08 | db.m6idn.8xlarge 14.16 | db.m6idn.large 0.885
db.m6idn.xlarge 1.77 | db.m8gd.12xlarge 14.2272 | db.m8gd.16xlarge 18.9696 | db.m8gd.24xlarge 28.4544
db.m8gd.2xlarge 2.3712 | db.m8gd.48xlarge 56.9088 | db.m8gd.4xlarge 4.7424 | db.m8gd.8xlarge 9.4848
db.m8gd.large 0.5928 | db.m8gd.xlarge 1.1856 | db.r5d.12xlarge 19.296 | db.r5d.16xlarge 25.728
db.r5d.24xlarge 38.592 | db.r5d.2xlarge 3.216 | db.r5d.4xlarge 6.432 | db.r5d.8xlarge 12.864
db.r5d.large 0.804 | db.r5d.xlarge 1.608 | db.r6gd.12xlarge 17.338 | db.r6gd.16xlarge 23.117
db.r6gd.2xlarge 2.89 | db.r6gd.4xlarge 5.779 | db.r6gd.8xlarge 11.558 | db.r6gd.large 0.722
db.r6gd.xlarge 1.445 | db.r6id.12xlarge 21.471 | db.r6id.16xlarge 28.628 | db.r6id.24xlarge 42.943
db.r6id.2xlarge 3.579 | db.r6id.32xlarge 57.257 | db.r6id.4xlarge 7.157 | db.r6id.8xlarge 14.314
db.r6id.large 0.895 | db.r6id.xlarge 1.789 | db.r6idn.12xlarge 27.912 | db.r6idn.16xlarge 37.215
db.r6idn.24xlarge 55.823 | db.r6idn.2xlarge 4.652 | db.r6idn.32xlarge 74.431 | db.r6idn.4xlarge 9.304
db.r6idn.8xlarge 18.608 | db.r6idn.large 1.163 | db.r6idn.xlarge 2.326 | db.r8gd.12xlarge 19.656
db.r8gd.16xlarge 26.208 | db.r8gd.24xlarge 39.312 | db.r8gd.2xlarge 3.276 | db.r8gd.48xlarge 78.624
db.r8gd.4xlarge 6.552 | db.r8gd.8xlarge 13.104 | db.r8gd.large 0.819 | db.r8gd.xlarge 1.638
db.x2iedn.16xlarge 91.296 | db.x2iedn.24xlarge 136.944 | db.x2iedn.2xlarge 11.412
db.x2iedn.32xlarge 182.592 | db.x2iedn.4xlarge 22.824 | db.x2iedn.8xlarge 45.648 | db.x2iedn.xlarge 5.706
"""

# Db2 (bring-your-own-license = Marketplace instance price): class, Standard Edition, Advanced
# Edition $/hour ("-": not offered in that edition)
DB2 = """
db.m6i.large 0.178 0.178 | db.m6i.xlarge 0.356 0.356 | db.m6i.2xlarge 0.712 0.712
db.m6i.4xlarge 1.424 1.424 | db.m6i.8xlarge 2.848 2.848 | db.m6i.12xlarge - 4.272 | db.m6i.16xlarge - 5.696
db.m6i.24xlarge - 8.544 | db.m6i.32xlarge - 11.392 | db.m6idn.large 0.295 - | db.m6idn.xlarge 0.59 -
db.m6idn.2xlarge 1.18 1.18 | db.m6idn.4xlarge 2.36 2.36 | db.m6idn.8xlarge 4.72 4.72
db.m6idn.12xlarge - 7.08 | db.m6idn.16xlarge - 9.44 | db.m6idn.24xlarge - 14.16 | db.m6idn.32xlarge - 18.88
db.m6in.large 0.258 0.258 | db.m6in.xlarge 0.516 0.516 | db.m6in.2xlarge 1.033 1.032
db.m6in.4xlarge 2.066 2.064 | db.m6in.8xlarge 4.131 4.128 | db.m6in.12xlarge - 6.197
db.m6in.16xlarge - 8.262 | db.m6in.24xlarge - 12.394 | db.m6in.32xlarge - 16.525 | db.m7i.large 0.178 0.178
db.m7i.xlarge 0.356 0.356 | db.m7i.2xlarge 0.712 0.712 | db.m7i.4xlarge 1.424 1.424
db.m7i.8xlarge 2.848 2.848 | db.m7i.12xlarge - 4.272 | db.m7i.16xlarge - 5.696 | db.m7i.24xlarge - 8.544
db.m7i.48xlarge - 17.088 | db.r6i.large 0.25 0.25 | db.r6i.xlarge 0.5 0.5 | db.r6i.2xlarge 1.0 1.0
db.r6i.4xlarge 2.0 2.0 | db.r6i.8xlarge - 4.0 | db.r6i.12xlarge - 6.0 | db.r6i.16xlarge - 8.0
db.r6i.24xlarge - 12.0 | db.r6i.32xlarge - 16.0 | db.r6idn.large 0.388 - | db.r6idn.xlarge 0.775 -
db.r6idn.2xlarge 1.551 1.552 | db.r6idn.4xlarge 3.101 3.104 | db.r6idn.8xlarge - 6.203
db.r6idn.12xlarge - 9.304 | db.r6idn.16xlarge - 12.405 | db.r6idn.24xlarge - 18.608
db.r6idn.32xlarge - 24.81 | db.r6in.large 0.346 0.346 | db.r6in.xlarge 0.692 0.692
db.r6in.2xlarge 1.384 1.384 | db.r6in.4xlarge 2.767 2.768 | db.r6in.8xlarge - 5.534
db.r6in.12xlarge - 8.302 | db.r6in.16xlarge - 11.069 | db.r6in.24xlarge - 16.603
db.r6in.32xlarge - 22.138 | db.r7i.large 0.25 0.25 | db.r7i.xlarge 0.5 0.5 | db.r7i.2xlarge 1.0 1.0
db.r7i.4xlarge 2.0 2.0 | db.r7i.8xlarge - 4.0 | db.r7i.12xlarge - 6.0 | db.r7i.16xlarge - 8.0
db.r7i.24xlarge - 12.0 | db.r7i.48xlarge - 24.0 | db.t3.small 0.036 0.036 | db.t3.medium 0.072 0.072
db.t3.large 0.145 0.145 | db.t3.xlarge 0.29 0.29 | db.t3.2xlarge 0.579 0.58 | db.x2iedn.xlarge 1.902 1.902
db.x2iedn.2xlarge - 3.804 | db.x2iedn.4xlarge - 7.608 | db.x2iedn.8xlarge - 15.216
db.x2iedn.16xlarge - 30.432 | db.x2iedn.24xlarge - 45.648 | db.x2iedn.32xlarge - 60.864
"""
# Oracle bring-your-own-license, Enterprise Edition (Standard Edition 2: the same on its 151
# classes but db.m8i / db.r8i.metal-96xl, under $0.001/hour apart): class, $/hour
ORACLE_BYOL = """
db.m3.medium 0.09 | db.m3.large 0.185 | db.m3.xlarge 0.37 | db.m3.2xlarge 0.74 | db.m4.large 0.175
db.m4.xlarge 0.35 | db.m4.2xlarge 0.7 | db.m4.4xlarge 1.401 | db.m4.10xlarge 3.502 | db.m4.16xlarge 5.6064
db.m5.large 0.171 | db.m5.xlarge 0.342 | db.m5.2xlarge 0.684 | db.m5.4xlarge 1.368 | db.m5.8xlarge 2.736
db.m5.12xlarge 4.104 | db.m5.16xlarge 5.472 | db.m5.24xlarge 8.208 | db.m5d.large 0.201
db.m5d.xlarge 0.403 | db.m5d.2xlarge 0.805 | db.m5d.4xlarge 1.61 | db.m5d.8xlarge 3.22
db.m5d.12xlarge 4.83 | db.m5d.16xlarge 6.441 | db.m5d.24xlarge 9.661 | db.m6i.large 0.171
db.m6i.xlarge 0.342 | db.m6i.2xlarge 0.684 | db.m6i.4xlarge 1.368 | db.m6i.8xlarge 2.736
db.m6i.12xlarge 4.104 | db.m6i.16xlarge 5.472 | db.m6i.24xlarge 8.208 | db.m6i.32xlarge 10.944
db.m6i.metal 8.208 | db.m6id.large 0.224 | db.m6id.xlarge 0.448 | db.m6id.2xlarge 0.896
db.m6id.4xlarge 1.792 | db.m6id.8xlarge 3.584 | db.m6id.12xlarge 5.376 | db.m6id.16xlarge 7.168
db.m6id.24xlarge 10.752 | db.m6id.32xlarge 14.336 | db.m6id.metal 10.752 | db.m6in.large 0.258
db.m6in.xlarge 0.516 | db.m6in.2xlarge 1.032 | db.m6in.4xlarge 2.064 | db.m6in.8xlarge 4.128
db.m6in.12xlarge 6.192 | db.m6in.16xlarge 8.256 | db.m6in.24xlarge 12.384 | db.m6in.32xlarge 16.512
db.m6in.metal 12.384 | db.m7i.large 0.178 | db.m7i.xlarge 0.356 | db.m7i.2xlarge 0.712
db.m7i.4xlarge 1.424 | db.m7i.8xlarge 2.848 | db.m7i.12xlarge 4.272 | db.m7i.16xlarge 5.696
db.m7i.24xlarge 8.544 | db.m7i.metal-24xl 6.408 | db.m7i.48xlarge 17.088 | db.m7i.metal-48xl 12.816
db.m8i.large 0.19 | db.m8i.xlarge 0.37 | db.m8i.2xlarge 0.75 | db.m8i.4xlarge 1.5 | db.m8i.8xlarge 2.99
db.m8i.12xlarge 4.49 | db.m8i.16xlarge 5.98 | db.m8i.24xlarge 8.97 | db.m8i.32xlarge 11.96
db.m8i.48xlarge 17.94 | db.m8i.metal-48xl 13.46 | db.m8i.metal-96xl 26.9136 | db.r3.large 0.24
db.r3.xlarge 0.475 | db.r3.2xlarge 0.945 | db.r3.4xlarge 1.89 | db.r4.large 0.24 | db.r4.xlarge 0.48
db.r4.2xlarge 0.96 | db.r4.4xlarge 1.92 | db.r4.8xlarge 3.84 | db.r4.16xlarge 7.68 | db.r5.large 0.233
db.r5.large.tpc1.mem2x 0.466 | db.r5.xlarge 0.466 | db.r5.xlarge.tpc2.mem2x 0.932
db.r5.xlarge.tpc2.mem4x 1.864 | db.r5.2xlarge 0.932 | db.r5.2xlarge.tpc1.mem2x 1.864
db.r5.2xlarge.tpc2.mem4x 3.728 | db.r5.2xlarge.tpc2.mem8x 7.456 | db.r5.4xlarge 1.864
db.r5.4xlarge.tpc2.mem2x 3.728 | db.r5.4xlarge.tpc2.mem3x 5.592 | db.r5.4xlarge.tpc2.mem4x 7.456
db.r5.6xlarge.tpc2.mem4x 11.184 | db.r5.8xlarge 3.728 | db.r5.8xlarge.tpc2.mem3x 11.184
db.r5.12xlarge 5.592 | db.r5.12xlarge.tpc2.mem2x 11.184 | db.r5.16xlarge 7.456 | db.r5.24xlarge 11.184
db.r5b.large 0.276 | db.r5b.large.tpc1.mem2x 0.551 | db.r5b.xlarge 0.551 | db.r5b.xlarge.tpc2.mem2x 1.103
db.r5b.xlarge.tpc2.mem4x 2.205 | db.r5b.2xlarge 1.103 | db.r5b.2xlarge.tpc1.mem2x 2.205
db.r5b.2xlarge.tpc2.mem4x 4.41 | db.r5b.2xlarge.tpc2.mem8x 8.821 | db.r5b.4xlarge 2.205
db.r5b.4xlarge.tpc2.mem2x 4.41 | db.r5b.4xlarge.tpc2.mem3x 6.615 | db.r5b.4xlarge.tpc2.mem4x 8.821
db.r5b.6xlarge.tpc2.mem4x 13.231 | db.r5b.8xlarge 4.41 | db.r5b.8xlarge.tpc2.mem3x 13.231
db.r5b.12xlarge 6.615 | db.r5b.16xlarge 8.821 | db.r5b.24xlarge 13.231 | db.r5d.large 0.266
db.r5d.xlarge 0.533 | db.r5d.2xlarge 1.065 | db.r5d.4xlarge 2.131 | db.r5d.8xlarge 4.261
db.r5d.12xlarge 6.392 | db.r5d.16xlarge 8.522 | db.r5d.24xlarge 12.783 | db.r6i.large 0.233
db.r6i.large.tpc1.mem2x 0.466 | db.r6i.xlarge 0.466 | db.r6i.xlarge.tpc2.mem2x 0.932
db.r6i.xlarge.tpc2.mem4x 1.864 | db.r6i.2xlarge 0.932 | db.r6i.2xlarge.tpc1.mem2x 1.864
db.r6i.2xlarge.tpc2.mem4x 3.728 | db.r6i.2xlarge.tpc2.mem8x 7.456 | db.r6i.4xlarge 1.864
db.r6i.4xlarge.tpc2.mem2x 3.728 | db.r6i.4xlarge.tpc2.mem3x 5.592 | db.r6i.4xlarge.tpc2.mem4x 7.456
db.r6i.6xlarge.tpc2.mem4x 11.184 | db.r6i.8xlarge 3.728 | db.r6i.8xlarge.tpc2.mem3x 11.184
db.r6i.8xlarge.tpc2.mem4x 14.912 | db.r6i.12xlarge 5.592 | db.r6i.16xlarge 7.456 | db.r6i.24xlarge 11.184
db.r6i.32xlarge 14.912 | db.r6i.metal 11.184 | db.r6id.large 0.298 | db.r6id.xlarge 0.596
db.r6id.2xlarge 1.192 | db.r6id.4xlarge 2.384 | db.r6id.8xlarge 4.768 | db.r6id.12xlarge 7.152
db.r6id.16xlarge 9.536 | db.r6id.24xlarge 14.304 | db.r6id.32xlarge 19.072 | db.r6id.metal 14.304
db.r6in.large 0.346 | db.r6in.xlarge 0.692 | db.r6in.2xlarge 1.384 | db.r6in.4xlarge 2.768
db.r6in.8xlarge 5.536 | db.r6in.12xlarge 8.304 | db.r6in.16xlarge 11.072 | db.r6in.24xlarge 16.608
db.r6in.32xlarge 22.144 | db.r6in.metal 16.608 | db.r7i.large 0.25 | db.r7i.xlarge 0.5
db.r7i.xlarge.tpc2.mem2x 1.0 | db.r7i.xlarge.tpc2.mem4x 2.0 | db.r7i.2xlarge 1.0
db.r7i.2xlarge.tpc2.mem4x 4.0 | db.r7i.2xlarge.tpc2.mem8x 8.0 | db.r7i.3xlarge.tpc2.mem4x 6.0
db.r7i.4xlarge 2.0 | db.r7i.4xlarge.tpc2.mem2x 4.0 | db.r7i.4xlarge.tpc2.mem3x 6.0
db.r7i.4xlarge.tpc2.mem4x 8.0 | db.r7i.6xlarge.tpc2.mem2x 6.0 | db.r7i.6xlarge.tpc2.mem4x 12.0
db.r7i.8xlarge 4.0 | db.r7i.8xlarge.tpc2.mem2x 8.0 | db.r7i.8xlarge.tpc2.mem3x 12.0 | db.r7i.12xlarge 6.0
db.r7i.16xlarge 8.0 | db.r7i.24xlarge 12.0 | db.r7i.metal-24xl 9.0 | db.r7i.48xlarge 24.0
db.r7i.metal-48xl 18.0 | db.r8i.large 0.26 | db.r8i.xlarge 0.53 | db.r8i.2xlarge 1.05 | db.r8i.4xlarge 2.1
db.r8i.8xlarge 4.2 | db.r8i.12xlarge 6.3 | db.r8i.16xlarge 8.4 | db.r8i.24xlarge 12.6
db.r8i.32xlarge 16.8 | db.r8i.48xlarge 25.2 | db.r8i.metal-48xl 18.9 | db.r8i.metal-96xl 37.80136054
db.t2.micro 0.017 | db.t2.small 0.034 | db.t2.medium 0.068 | db.t2.large 0.136 | db.t2.xlarge 0.272
db.t2.2xlarge 0.544 | db.t3.small 0.034 | db.t3.medium 0.068 | db.t3.large 0.136 | db.t3.xlarge 0.272
db.t3.2xlarge 0.544 | db.x1.16xlarge 11.2 | db.x1.32xlarge 22.4 | db.x1e.xlarge 1.4011
db.x1e.2xlarge 2.8022 | db.x1e.4xlarge 5.6045 | db.x1e.8xlarge 11.209 | db.x1e.16xlarge 22.4179
db.x1e.32xlarge 44.8358 | db.x2idn.16xlarge 11.2 | db.x2idn.24xlarge 16.8 | db.x2idn.32xlarge 22.4
db.x2idn.metal 16.8 | db.x2iedn.xlarge 1.902 | db.x2iedn.2xlarge 3.804 | db.x2iedn.4xlarge 7.608
db.x2iedn.8xlarge 15.216 | db.x2iedn.16xlarge 30.432 | db.x2iedn.24xlarge 45.648
db.x2iedn.32xlarge 60.864 | db.x2iedn.metal 45.648 | db.x2iezn.2xlarge 3.036 | db.x2iezn.4xlarge 6.072
db.x2iezn.6xlarge 9.107 | db.x2iezn.8xlarge 12.143 | db.x2iezn.12xlarge 18.215 | db.x2iezn.metal 13.661
db.z1d.large 0.342 | db.z1d.xlarge 0.683 | db.z1d.2xlarge 1.368 | db.z1d.3xlarge 2.052
db.z1d.6xlarge 4.104 | db.z1d.12xlarge 8.208
"""


def _rows(text):
    return [entry.split() for line in text.strip().splitlines() for entry in line.split("|")]


def test_the_price_list_is_read():
    assert len(_rows(SINGLE_AZ)) == 305 and len(_rows(CLUSTER)) == 99
    assert len(_rows(DB2)) == 84 and len(_rows(ORACLE_BYOL)) == 256


@pytest.mark.parametrize("klass,mysql,postgres", _rows(SINGLE_AZ), ids=lambda v: v if v.startswith("db.") else "")
def test_every_single_az_class_is_priced(klass, mysql, postgres):
    """Bug: 122 classes of the price list were "price unknown" (db.m7i, db.r8g, db.x2g ...),
    12 mispriced by the family scaling, and PostgreSQL was priced at the MySQL rate."""
    assert rds_monthly(klass) == round(float(mysql) * HOURS_PER_MONTH, 2)
    assert rds_monthly(klass, "mysql") == rds_monthly(klass, "mariadb") == rds_monthly(klass)
    assert rds_monthly(klass, "postgres") == round(float(postgres) * HOURS_PER_MONTH, 2)


@pytest.mark.parametrize("klass,hourly", _rows(CLUSTER), ids=lambda v: v if v.startswith("db.") else "")
def test_every_cluster_class_is_priced(klass, hourly):
    assert rds_cluster_monthly(klass) == round(float(hourly) * HOURS_PER_MONTH, 2)


@pytest.mark.parametrize("engine", ["aurora-postgresql", "aurora-mysql", "postgresql", "custom-sqlserver-ee",
                                    "sqlserver-se", "", None])
def test_other_engines_keep_the_mysql_baseline(engine):
    assert rds_monthly("db.r5.large", engine) == round(0.24 * HOURS_PER_MONTH, 2)


@pytest.mark.parametrize("klass,standard,advanced", _rows(DB2), ids=lambda v: v if v.startswith("db.") else "")
@pytest.mark.parametrize("model", ["bring-your-own-license", "marketplace-license"])
def test_every_db2_class_is_priced(klass, standard, advanced, model):
    """Review of lot 178: Db2 was priced at the MySQL rate in 3.13.0 (up to 6.2% low: db.t3.large
    / xlarge / 2xlarge; 61 of its 84 classes unpriced; no note for bring-your-own-license)."""
    for engine, hourly in (("db2-se", standard), ("db2-ae", advanced)):
        if hourly != "-":
            assert rds_monthly(klass, engine, model) == round(float(hourly) * HOURS_PER_MONTH, 2)


@pytest.mark.parametrize("klass,hourly", _rows(ORACLE_BYOL), ids=lambda v: v if v.startswith("db.") else "")
@pytest.mark.parametrize("engine", ["oracle-ee", "oracle-se2", "oracle-ee-cdb", "oracle-se2-cdb"])
def test_every_oracle_byol_class_is_priced(klass, hourly, engine):
    """Review of lot 178: Oracle bring-your-own-license was priced at the MySQL rate in 3.13.0,
    with no note: up to 7.3% high (db.r6i), .metal priced as a large size (db.m6i.metal $124.83
    instead of $5,991.84), 197 of its 256 classes unpriced."""
    if engine.startswith("oracle-se2") and klass in ("db.m8i.metal-96xl", "db.r8i.metal-96xl"):
        hourly = {"db.m8i.metal-96xl": "26.914", "db.r8i.metal-96xl": "37.801"}[klass]
    expected = round(float(hourly) * HOURS_PER_MONTH, 2)
    assert rds_monthly(klass, engine, "bring-your-own-license") == pytest.approx(expected, abs=0.3)
    if not engine.startswith("oracle-se2"):
        assert rds_monthly(klass, engine, "bring-your-own-license") == expected


# (lot 181: Oracle SE2 licence-included and SQL Server bring-your-own-media have their own
# prices, tests/test_regress_lot181_cost.py)
@pytest.mark.parametrize("engine,model", [("oracle-ee", "license-included"), ("sqlserver-ee", "license-included"),
                                          ("custom-oracle-ee", "bring-your-own-license"),
                                          ("custom-sqlserver-ee", "bring-your-own-media"), ("mariadb", None)])
def test_engines_without_own_prices_keep_the_mysql_table(engine, model):
    assert rds_monthly("db.r5.large", engine, model) == round(0.24 * HOURS_PER_MONTH, 2)


def test_oracle_byol_unknown_class_is_not_a_mysql_guess():
    """A class Oracle does not offer (db.t4g, in the MySQL table) is "price unknown"."""
    assert rds_monthly("db.t4g.micro", "oracle-ee", "bring-your-own-license") == 0.0
    assert rds_monthly("db.r5.96xlarge", "oracle-ee", "bring-your-own-license") == pytest.approx(
        round(0.233 * 192 * HOURS_PER_MONTH, 2), abs=0.02)


@pytest.mark.parametrize("engine,model,note", [
    ("db2-se", "bring-your-own-license", ""),
    ("db2-ae", "marketplace-license", " (the Db2 Marketplace licence is billed on top)"),
    ("db2-se", None, " (the Db2 Marketplace licence is billed on top)"),
    ("oracle-ee", "bring-your-own-license", ""),
    ("oracle-se2-cdb", "bring-your-own-license", ""),
    ("custom-oracle-ee", "bring-your-own-license", " (MySQL baseline price: the RDS Custom for Oracle price differs)"),
    ("custom-oracle-ee", None, " (MySQL baseline price: the RDS Custom for Oracle price differs)"),
    ("sqlserver-ee", "bring-your-own-media", ""),   # its own prices since lot 181
    ("custom-sqlserver-ee", "bring-your-own-media", " (MySQL baseline price: this engine's price differs)"),
    ("sqlserver-web", "license-included",
     " (MySQL baseline price: this engine's licence-included price is usually higher)"),
    ("oracle-se2", "license-included", ""),   # its own prices since lot 181
    ("oracle-ee", "license-included",
     " (MySQL baseline price: this engine's licence-included price is usually higher)"),
    ("custom-sqlserver-se", None, " (MySQL baseline price: this engine's licence-included price is usually higher)"),
    ("postgres", "postgresql-license", ""), ("mysql", "general-public-license", ""), ("mariadb", None, ""),
])
def test_engine_price_notes(engine, model, note):
    """Review of lot 178: every engine priced at the MySQL baseline says so; those with their
    own prices (PostgreSQL, Db2, Oracle BYOL) do not."""
    assert _pricing.engine_price_note(engine, model) == note


def test_rds_004_db2_byol_repro():
    """The review's repro: a Db2 bring-your-own-license db.r6i.2xlarge was $700.80, no note."""
    [finding] = _rds("check_multi_az_non_prod", _db("db2-se", "db.r6i.2xlarge", MultiAZ=True,
                                                     LicenseModel="bring-your-own-license"))
    assert finding.monthly_savings == 730.0 and "MySQL baseline" not in finding.risk


@pytest.mark.parametrize("check,monthly", [("check_multi_az_non_prod", round(0.233 * HOURS_PER_MONTH, 2)),
                                           ("check_idle_instances", 2 * round(0.233 * HOURS_PER_MONTH, 2)),
                                           ("check_unused_read_replicas", 2 * round(0.233 * HOURS_PER_MONTH, 2))])
def test_rds_checks_price_oracle_byol(check, monthly):
    extra = {"ReadReplicaSourceDBInstanceIdentifier": "prod-db"} if check == "check_unused_read_replicas" else {}
    [finding] = _rds(check, _db("oracle-ee", "db.r5.large", MultiAZ=True, LicenseModel="bring-your-own-license",
                                **extra))
    assert finding.monthly_savings == monthly and "MySQL baseline" not in finding.risk


def test_rds_002_prices_oracle_byol():
    [finding] = _rds("check_oversized_instances", _db("oracle-ee", "db.r5.2xlarge",
                                                       LicenseModel="bring-your-own-license"))
    assert finding.monthly_savings == round((0.932 - 0.466) * HOURS_PER_MONTH, 2)


def test_postgres_names_case_and_spaces():
    assert rds_monthly("db.r5.large", "Postgres") == rds_monthly("db.r5.large", " postgres") == round(
        0.25 * HOURS_PER_MONTH, 2)


@pytest.mark.parametrize("klass,engine,monthly", [
    # an unlisted size: the family scales the engine's own price
    ("db.r5.96xlarge", "postgres", round(0.25 * 192 * HOURS_PER_MONTH, 2)),
    ("db.r5.96xlarge", "mysql", round(0.24 * 192 * HOURS_PER_MONTH, 2)),
    ("db.r7i.96xlarge", "postgres", round(0.25 * 192 * HOURS_PER_MONTH, 2)),
    ("db.zz9.large", "postgres", 0.0),
    ("db.r5.huge", "postgres", 0.0),
])
def test_family_fallback_per_engine(klass, engine, monthly):
    assert rds_monthly(klass, engine) == pytest.approx(monthly, abs=0.011)


def test_postgres_downsize_uses_postgres_prices():
    saving, target = downsize("db.r5.2xlarge", lambda klass: rds_monthly(klass, "postgres"))
    assert target == "db.r5.xlarge" and saving == round((1.0 - 0.5) * HOURS_PER_MONTH, 2)


def _rds(check, *dbs):
    """Run an RDS check on a listing of *dbs*: no connection, 0.5% CPU, no Blue/Green."""
    import importlib
    mod = importlib.import_module(f"kosty.providers.aws.services.rds.{check}")

    def metrics(cw, queries, *args, **kwargs):
        return {q[0]: [0.5] if q[2] == "CPUUtilization" else [0] for q in queries}
    rds = MagicMock()
    rds.get_paginator.return_value.paginate.return_value = []
    session = MagicMock()
    session.client.return_value = rds
    with ExitStack() as stack:
        stack.enter_context(patch.object(mod, "iter_items", side_effect=lambda *a, **k: iter(dbs)))
        stack.enter_context(patch.object(mod, "get_account_id", return_value=ACCOUNT_ID))
        if hasattr(mod, "metric_values"):
            stack.enter_context(patch.object(mod, "metric_values", side_effect=metrics))
        if hasattr(mod, "blue_green_members"):
            stack.enter_context(patch.object(mod, "blue_green_members", return_value={}))
        errors = stack.enter_context(collect_contained_errors(check, "us-east-1"))
        findings = getattr(mod, check)(session=session, region="us-east-1")
    assert errors.messages == []
    return findings


def _db(engine, klass="db.r5.2xlarge", **extra):
    return dict({"DBInstanceIdentifier": "dev-db", "DBInstanceClass": klass, "Engine": engine,
                 "EngineVersion": "16.4", "DBInstanceStatus": "available", "InstanceCreateTime": OLD,
                 "MultiAZ": False, "DBInstanceArn": f"arn:aws:rds:us-east-1:{ACCOUNT_ID}:db:dev-db"}, **extra)


PG_2XL, MY_2XL = round(1.0 * HOURS_PER_MONTH, 2), round(0.96 * HOURS_PER_MONTH, 2)


@pytest.mark.parametrize("engine,monthly", [("postgres", PG_2XL), ("mysql", MY_2XL)])
def test_rds_004_postgres_price(engine, monthly):
    [finding] = _rds("check_multi_az_non_prod", _db(engine, MultiAZ=True))
    assert finding.monthly_savings == monthly and "MySQL baseline" not in finding.risk


@pytest.mark.parametrize("engine,monthly", [("postgres", 2 * PG_2XL), ("mysql", 2 * MY_2XL)])
def test_rds_001_postgres_price(engine, monthly):
    [finding] = _rds("check_idle_instances", _db(engine, MultiAZ=True))
    assert finding.monthly_savings == monthly and "price unknown" not in finding.risk


@pytest.mark.parametrize("engine,monthly", [("postgres", PG_2XL - round(0.5 * HOURS_PER_MONTH, 2)),
                                            ("mysql", MY_2XL - round(0.48 * HOURS_PER_MONTH, 2))])
def test_rds_002_postgres_price(engine, monthly):
    [finding] = _rds("check_oversized_instances", _db(engine))
    assert finding.monthly_savings == pytest.approx(monthly, abs=0.001)


@pytest.mark.parametrize("engine,monthly", [("postgres", PG_2XL), ("mysql", MY_2XL)])
def test_rds_003_postgres_price(engine, monthly):
    [finding] = _rds("check_unused_read_replicas", _db(engine, ReadReplicaSourceDBInstanceIdentifier="prod-db"))
    assert finding.monthly_savings == monthly


def test_rds_001_new_class_is_priced():
    [finding] = _rds("check_idle_instances", _db("postgres", "db.r8g.xlarge"))
    assert finding.monthly_savings == round(0.478 * HOURS_PER_MONTH, 2) and "price unknown" not in finding.risk


# --------------------------------------------------------------------------
# 4. s3-001: incomplete multipart uploads are not an empty bucket
# --------------------------------------------------------------------------

def _s3(check, uploads, objects=False):
    from kosty.providers.aws.services.s3 import _regions, check_cost
    _regions.clear_cache()
    aws = StubbedAWS()
    s3 = aws.stub("s3")
    s3.add_response("list_buckets", {"Buckets": [{"Name": "b"}]})
    if check == "check_no_lifecycle":
        s3.add_response("get_bucket_location", {"LocationConstraint": "eu-west-1"}, {"Bucket": "b"})
        s3.add_client_error("get_bucket_lifecycle_configuration", "NoSuchLifecycleConfiguration",
                            expected_params={"Bucket": "b"})
    s3.add_response("list_objects_v2", {"Contents": [{"Key": "k", "Size": 1}]} if objects else {"KeyCount": 0},
                    {"Bucket": "b", "MaxKeys": 1})
    if not objects:
        s3.add_response("list_object_versions", {}, {"Bucket": "b", "MaxKeys": 1})
        if check == "check_empty_buckets":
            if isinstance(uploads, Exception):
                s3.add_client_error("list_multipart_uploads", "AccessDenied", "denied", 403,
                                    expected_params={"Bucket": "b", "MaxUploads": 1})
            else:
                s3.add_response("list_multipart_uploads",
                                {"Bucket": "b", "Uploads": [{"Key": "big.iso", "UploadId": "u1", "Initiated": OLD}]}
                                if uploads else {"Bucket": "b"}, {"Bucket": "b", "MaxUploads": 1})
                if not uploads:
                    s3.add_response("get_bucket_location", {"LocationConstraint": "eu-west-1"}, {"Bucket": "b"})
    with aws, collect_contained_errors(check, "us-east-1") as errors:
        findings = getattr(check_cost, check)(session=aws.session, region=aws.region)
    return [(f.resource_id, f.region, f.issue) for f in findings], errors.messages


def test_s3_001_bucket_with_only_multipart_uploads_is_not_empty():
    """Bug: "Empty bucket ... Minimal cost" on a bucket whose only content is incomplete
    multipart uploads (billed until aborted; s3-002 reports them)."""
    assert _s3("check_empty_buckets", uploads=True) == ([], [])


def test_s3_001_empty_bucket_still_reported():
    assert _s3("check_empty_buckets", uploads=False) == ([("b", "eu-west-1", "Empty bucket")], [])


def test_s3_001_bucket_with_objects_lists_no_upload():
    assert _s3("check_empty_buckets", uploads=None, objects=True) == ([], [])


def test_s3_001_unreadable_uploads_is_an_error_not_an_empty_bucket():
    findings, errors = _s3("check_empty_buckets", uploads=PermissionError())
    assert findings == [] and len(errors) == 1 and "AccessDenied" in errors[0]


def test_s3_003_uploads_only_bucket_unchanged():
    """s3-003 ("No lifecycle policy on bucket with data", 50-70% from tiering) keeps judging
    objects and versions only: the uploads are s3-002's."""
    assert _s3("check_no_lifecycle", uploads=True) == ([], [])


# --------------------------------------------------------------------------
# Review 2: rds-002's smallest sizes per engine, its no-saving texts
# --------------------------------------------------------------------------

@pytest.mark.parametrize("klass,engine,smallest", [
    ("db.t3.small", "oracle-ee", True), ("db.t3.micro", "oracle-ee", False), ("db.t3.medium", "oracle-se2", False),
    ("db.t2.micro", "oracle-ee", True), ("db.t3.small", "db2-se", True), ("db.t3.small", "db2-ae", True),
    ("db.t3.micro", "mysql", True), ("db.t3.small", "mysql", False), ("db.t3.micro", None, True),
    ("db.t4g.micro", "oracle-ee", True),
    ("db.x2idn.16xlarge", "oracle-ee", True), ("db.x2idn.24xlarge", "oracle-ee", False),
    ("db.x2iezn.2xlarge", "oracle-ee", True), ("db.x2iezn.4xlarge", "oracle-ee", False),
])
def test_smallest_rds_size_per_engine(klass, engine, smallest):
    """Review 2 of lot 178: without the orderable classes, Oracle's and Db2's db.t3 start at
    small (price list), db.x2idn at 16xlarge, db.x2iezn at 2xlarge."""
    from kosty.providers.aws.services.rds.check_oversized_instances import _smallest_rds_size
    assert _smallest_rds_size(klass, engine) is smallest


def _oracle_families():
    families = {}
    for klass in _pricing.RDS_ORACLE_BYOL_HOURLY:
        family, _, size = klass.rpartition(".")
        if _pricing._size_units(size) is not None:
            families.setdefault(family, set()).add(size)
    return sorted(families.items())


@pytest.mark.parametrize("family,sizes", _oracle_families())
def test_smallest_size_rule_matches_the_oracle_table(family, sizes):
    """As tests/test_regress_lot128_cost.py for the MySQL tables: Oracle's smallest listed
    size of each family is the rule's smallest, and no larger size is."""
    from kosty.providers.aws.services.rds.check_oversized_instances import _smallest_rds_size
    smallest = min(sizes, key=_pricing._size_units)
    assert _smallest_rds_size(f"{family}.{smallest}", "oracle-ee")
    for size in sizes - {smallest}:
        assert not _smallest_rds_size(f"{family}.{size}", "oracle-ee"), f"{family}.{size}"


def _oversized(db, orderable=()):
    """rds-002 on one database at 0.5% CPU; *orderable* classes answered (none: the rule)."""
    import importlib
    mod = importlib.import_module("kosty.providers.aws.services.rds.check_oversized_instances")
    rds = MagicMock()
    rds.get_paginator.return_value.paginate.return_value = [
        {"OrderableDBInstanceOptions": [{"DBInstanceClass": c} for c in orderable]}]
    session = MagicMock()
    session.client.return_value = rds
    with ExitStack() as stack:
        stack.enter_context(patch.object(mod, "iter_items", side_effect=lambda *a, **k: iter([db])))
        stack.enter_context(patch.object(mod, "get_account_id", return_value=ACCOUNT_ID))
        stack.enter_context(patch.object(mod, "metric_values",
                                         side_effect=lambda cw, queries, *a, **k: {q[0]: [0.5] for q in queries}))
        stack.enter_context(patch.object(mod, "blue_green_members", return_value={}))
        errors = stack.enter_context(collect_contained_errors("check_oversized_instances", "us-east-1"))
        findings = mod.check_oversized_instances(session=session, region="us-east-1")
    assert errors.messages == []
    return findings


def test_rds_002_oracle_t3_small_is_not_downsized():
    db = _db("oracle-ee", "db.t3.small", LicenseModel="bring-your-own-license")
    assert _oversized(db) == []


def test_rds_002_priced_class_without_smaller_class():
    """Review 2 of lot 178: "price unknown for db.r5.2xlarge.tpc2.mem4x" on a priced class."""
    [finding] = _oversized(_db("oracle-ee", "db.r5.2xlarge.tpc2.mem4x", LicenseModel="bring-your-own-license"),
                           orderable=["db.r5.large.tpc1.mem2x"])
    assert finding.monthly_savings == 0
    assert finding.risk == ("Low CPU — downsize to a smaller class (no smaller class known in its family:"
                            " no saving computed)")


def test_rds_002_unpriced_target_is_named():
    """A priced class whose next smaller size is not priced names that size."""
    from kosty.providers.aws.services.rds import check_oversized_instances as mod
    with patch.object(mod, "rds_monthly", side_effect=lambda klass, *a: {"db.r5.4xlarge": 1360.72}.get(klass, 0.0)):
        [finding] = _oversized(_db("oracle-ee", "db.r5.4xlarge", LicenseModel="bring-your-own-license"),
                               orderable=["db.r5.large", "db.r5.2xlarge", "db.r5.4xlarge"])
    assert finding.monthly_savings == 0
    assert finding.risk == "Low CPU — downsize to db.r5.2xlarge (price unknown for db.r5.2xlarge)"


def test_rds_002_unpriced_class_still_says_so():
    [finding] = _oversized(_db("mysql", "db.zz9.2xlarge"), orderable=["db.zz9.large", "db.zz9.xlarge"])
    assert finding.risk == "Low CPU — downsize to db.zz9.xlarge (price unknown for db.zz9.2xlarge)"


# --------------------------------------------------------------------------
# Review 3: every engine's smallest class of each family (price list)
# --------------------------------------------------------------------------

# AmazonRDS us-east-1 bulk file (2026-12-10), OnDemand Single-AZ / Multi-AZ instance rows (Aurora
# with I/O-Optimized; SQL Server and Oracle editions with every licence model, RDS Custom apart;
# Outposts left out): the engines (RDS Engine names) and, for each family, its smallest size
# ("m5.large" = db.m5 starts at large). SQL Server "Standard Developer" is sqlserver-dev-se
# (botocore's engine names; added by lot 181).
ENGINE_MINIMA = """
aurora aurora-mysql: r3.large r4.large r5.large r6g.large r6i.large r7g.large r7i.large r8a.large r8g.large
    r9g.large t2.small t3.small t4g.medium x2g.large
aurora-postgresql: r4.large r5.large r6g.large r6gd.xlarge r6i.large r6id.24xlarge r7g.large r7i.large
    r8a.large r8g.large r8gd.xlarge r9g.large t3.medium t4g.medium x2g.large
custom-oracle-ee custom-oracle-ee-cdb: m5.large m6i.large m7i.large r5.large r5b.large r6i.large r7i.large
    t3.medium x2iedn.xlarge x2iezn.2xlarge
custom-oracle-se2 custom-oracle-se2-cdb: m6i.large m7i.large r5b.large r6i.large r7i.large t3.medium
    x2iedn.xlarge x2iezn.2xlarge
custom-sqlserver-dev: m5.xlarge m6i.xlarge r5.xlarge r5b.xlarge r6i.xlarge x2iedn.xlarge
custom-sqlserver-ee: m5.large m6i.large r5.large r5b.xlarge r6i.large x2iedn.xlarge
custom-sqlserver-se: m5.large m6i.large r5.large r5b.large r6i.large x2iedn.xlarge
custom-sqlserver-web: m5.large m6i.large r5.large r5b.large r6i.large
db2-ae: m6i.large m6idn.2xlarge m6in.large m7i.large r6i.large r6idn.2xlarge r6in.large r7i.large t3.small
    x2iedn.xlarge
db2-ce: m7i.large t3.small
db2-se: m6i.large m6idn.large m6in.large m7i.large r6i.large r6idn.large r6in.large r7i.large t3.small
    x2iedn.xlarge
mariadb: m3.medium m4.large m5.large m5d.large m6g.large m6gd.large m6i.large m6id.large m6idn.large
    m6in.large m7g.large m7i.large m8a.large m8g.large m8gd.large m9g.large r3.large r4.large r5.large
    r5b.large r5d.large r6g.large r6gd.large r6i.large r6id.large r6idn.large r6in.large r7g.large r7i.large
    r8a.large r8g.large r8gd.large r9g.large t2.micro t3.micro t4g.micro x2g.large x2iedn.xlarge
mysql postgres: m1.small m2.xlarge m3.medium m4.large m5.large m5d.large m6g.large m6gd.large m6i.large
    m6id.large m6idn.large m6in.large m7g.large m7i.large m8a.large m8g.large m8gd.large m9g.large r3.large
    r4.large r5.large r5b.large r5d.large r6g.large r6gd.large r6i.large r6id.large r6idn.large r6in.large
    r7g.large r7i.large r8a.large r8g.large r8gd.large r9g.large t1.micro t2.micro t3.micro t4g.micro
    x2g.large x2iedn.xlarge
oracle-ee oracle-ee-cdb: m3.medium m4.large m5.large m5d.large m6i.large m6id.large m6in.large m7i.large
    m8i.large r3.large r4.large r5.large r5b.large r5d.large r6i.large r6id.large r6in.large r7i.large
    r8i.large t2.micro t3.small x1.16xlarge x1e.xlarge x2idn.16xlarge x2iedn.xlarge x2iezn.2xlarge z1d.large
oracle-se2 oracle-se2-cdb: m3.medium m4.large m5.large m5d.large m6i.large m6id.large m6in.large m7i.large
    m8i.large r3.large r4.large r5.large r5b.large r5d.large r6i.large r6id.large r6in.large r7i.large
    r8i.large t2.micro t3.small x1e.xlarge x2iedn.xlarge x2iezn.2xlarge z1d.large
sqlserver-dev-ee: m6i.xlarge m7i.xlarge m8a.large m8i.large m8id.large r6i.xlarge r7i.xlarge r8a.large
    r8i.large r8id.large x2m.xlarge
sqlserver-dev-se: m7i.large m8a.large m8i.large m8id.large r7i.large r8a.large r8i.large r8id.large x2m.xlarge
sqlserver-ee: m4.xlarge m5.xlarge m5d.xlarge m6i.xlarge m7i.xlarge m8a.xlarge m8i.xlarge m8id.xlarge
    r4.xlarge r5.xlarge r5b.xlarge r5d.xlarge r6i.xlarge r7i.xlarge r8a.xlarge r8i.xlarge r8id.xlarge
    t3.xlarge x1.16xlarge x1e.xlarge x2iedn.xlarge x2m.xlarge z1d.xlarge
sqlserver-ex: t2.micro t3.micro
sqlserver-se: m4.large m5.large m5d.large m6i.large m7i.large m8a.large m8i.large m8id.large r4.large
    r5.large r5b.large r5d.large r6i.large r7i.large r8a.large r8i.large r8id.large t3.xlarge x1.16xlarge
    x1e.xlarge x2iedn.xlarge x2m.xlarge z1d.large
sqlserver-web: m4.large m5.large m5d.large m6i.large m7i.large m8a.large m8i.large m8id.large r3.large
    r4.large r5.large r5b.large r5d.large r6i.large r7i.large r8a.large r8i.large r8id.large t2.small
    t3.small z1d.large
"""


def _engine_minima():
    cases, engines = [], []
    for line in ENGINE_MINIMA.strip().splitlines():
        if not line.startswith(" "):
            names, _, line = line.partition(":")
            engines = names.split()
        for item in line.split():
            family, _, size = item.rpartition(".")
            cases += [(engine, f"db.{family}", size) for engine in engines]
    return cases


def test_engine_minima_are_read():
    cases = _engine_minima()
    assert len({engine for engine, _f, _s in cases}) == 27 and len(cases) == 437


@pytest.mark.parametrize("engine,family,smallest", _engine_minima(), ids=lambda v: str(v))
def test_smallest_rds_size_matches_each_engine(engine, family, smallest):
    """Review 3 of lot 178: without the orderable classes, rds-002 takes each family's smallest
    size from its rule: for every engine it must be the price list's (SQL Server Enterprise has no
    db.m5.large, Aurora PostgreSQL no db.t3.small ...): a size the engine does not offer is not
    suggested, and the smallest one is not downsized."""
    from kosty.providers.aws.services.rds.check_oversized_instances import _smallest_rds_size
    assert _smallest_rds_size(f"{family}.{smallest}", engine)
    for size in ("micro", "small", "medium", "large", "xlarge", "2xlarge", "4xlarge", "24xlarge"):
        if _pricing._size_units(size) > _pricing._size_units(smallest):
            assert not _smallest_rds_size(f"{family}.{size}", engine)


@pytest.mark.parametrize("klass,engine,smallest", [
    ("db.m5.xlarge", "SQLSERVER-EE", True), ("db.m5.large", "sqlserver-ee", False),
    ("db.m5.large", "sqlserver-se", True), ("db.m5.large", None, True), ("db.t3.micro", "sqlserver-ex", True),
])
def test_engine_names_and_other_engines(klass, engine, smallest):
    from kosty.providers.aws.services.rds.check_oversized_instances import _smallest_rds_size
    assert _smallest_rds_size(klass, engine) is smallest


def test_rds_002_sqlserver_ee_xlarge_is_not_downsized():
    """Bug: a SQL Server Enterprise db.m5.xlarge at low CPU was told to move to db.m5.large,
    which SQL Server Enterprise does not offer (orderable classes unreadable)."""
    db = _db("sqlserver-ee", "db.m5.xlarge", LicenseModel="license-included")
    assert _oversized(db) == []
    assert len(_oversized(_db("sqlserver-ee", "db.m5.2xlarge", LicenseModel="license-included"))) == 1

