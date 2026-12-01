"""Regression tests for lot 70 (3.13.1, 17th audit): cost findings."""

import pytest

from tests.test_regress_lot30_check_coverage import _instances, _clean
from tests.test_regress_lot39_cost import _ec2
from tests.aws_stubs import StubbedAWS


# --------------------------------------------------------------------------
# 1. ec2-004 follows AWS's previous-generation list
# --------------------------------------------------------------------------

@pytest.mark.parametrize("itype,flagged", [
    ("t2.micro", False), ("t3.micro", False),
    ("a1.large", True), ("m2.xlarge", True), ("i2.xlarge", True), ("g3.4xlarge", True), ("g3s.xlarge", True),
    ("p3dn.24xlarge", True), ("m4.large", True), ("r4.large", True),
])
def test_ec2_004_previous_generation_list(itype, flagged):
    """Bug: t2 (a current generation per AWS) was flagged; a1, m2, i2, g3 and
    p3dn (previous generation) were not."""
    from kosty.providers.aws.services.ec2.check_previous_generation import check_previous_generation
    aws = StubbedAWS()
    _instances(aws, [{"Name": "instance-state-name", "Values": ["running", "stopped"]}],
               {"InstanceId": "i-1", "InstanceType": itype})
    with aws, _clean():
        findings = check_previous_generation(session=aws.session, region=aws.region)
    assert bool(findings) is flagged


# --------------------------------------------------------------------------
# 2. ec2-002 / ec2-003 say when the Linux price understates the platform
# --------------------------------------------------------------------------

@pytest.mark.parametrize("check", ["idle", "oversized"])
@pytest.mark.parametrize("platform,noted", [("Windows", True), ("Windows with SQL Server Enterprise", True),
                                            ("Red Hat Enterprise Linux", True), ("Linux/UNIX", False)])
def test_platform_price_note(check, platform, noted):
    [(_severity, saving, risk)] = _ec2(check, "m5.xlarge", PlatformDetails=platform)
    assert saving > 0
    assert ("Linux price" in risk) is noted


# --------------------------------------------------------------------------
# 3. Previous-generation families start at their real smallest size
# --------------------------------------------------------------------------

@pytest.mark.parametrize("instance_type", ["i2.xlarge", "m2.xlarge", "cr1.8xlarge", "hs1.8xlarge"])
def test_old_families_smallest_size(instance_type):
    from kosty.providers.aws.services._pricing import is_smallest_size
    assert is_smallest_size(instance_type)
