"""Regression tests of lot 185 (audit 49, cost).

1. rds-002 suggested the next smaller size of the family without checking that the engine
   and its licence model offer it: DescribeOrderableDBInstanceOptions was called without
   LicenseModel and only used to skip each family's smallest class. An Oracle SE2
   licence-included db.x2iedn.4xlarge (the only size of that family SE2 licence-included
   offers) was told "downsize to db.x2iedn.2xlarge" $6,110.10 (priced by family scaling); an
   SE2 bring-your-own-license db.r6i.32xlarge "db.r6i.24xlarge" $2,721.44, a
   db.m7i.metal-24xl "db.m7i.16xlarge" $519.76 (SE2 BYOL offers neither). The smaller class is
   now the largest one of the family that the engine version offers with the instance's
   licence model (and Multi-AZ when the instance is), else the price list's;
2. Multi-AZ SQL Server: the price list bills the standby's Windows licence fee (its
   WindowsLicenseMultiplier column is 2 on every Multi-AZ "Unbundled Licensing" row, 1 on the
   Single-AZ ones), which rds-001 to rds-004 left out ("if billed, not included");
3. the release notes priced a licence-included Enterprise db.m7i.large, a class SQL Server
   Enterprise does not offer;
4. sg-003 called a security group "Orphaned" when another group's rules reference it (it
   cannot be deleted: DependencyViolation).

Price list: AmazonRDS us-east-1 bulk file (2026-12-10), OnDemand Single-AZ and Multi-AZ
"Database Instance" rows, RDS Custom and Outposts rows left out.
"""
import importlib
import pathlib
from contextlib import ExitStack
from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError

from kosty.providers.aws.error_utils import collect_contained_errors
from kosty.providers.aws.services import _pricing
from kosty.providers.aws.services._pricing import rds_monthly, rds_standby_monthly, sqlserver_vcpus
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS
from tests.test_regress_lot178_cost import _db, _rds
from tests.test_regress_lot181_cost import _month

# The classes each engine offers with each licence model (kosty engine name, LicenseModel):
# family (without "db.") and its sizes, smallest first. Oracle classes with tpc / mem
# suffixes (no size kosty compares) left out. The price list does not tell the -cdb engines apart.
OFFERED = """
aurora-mysql general-public-license:
    r3 large xlarge 2xlarge 4xlarge 8xlarge | r4 large xlarge 2xlarge 4xlarge 8xlarge 16xlarge | r5 large xlarge
    2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge | r6g large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge
    | r6i large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 32xlarge | r7g large xlarge 2xlarge
    4xlarge 8xlarge 12xlarge 16xlarge | r7i large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 48xlarge
    | r8a large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 48xlarge | r8g large xlarge 2xlarge
    4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 48xlarge | r9g large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge
    24xlarge 48xlarge | t2 small medium | t3 small medium large | t4g medium large | x2g large xlarge 2xlarge
    4xlarge 8xlarge 12xlarge 16xlarge
aurora-postgresql postgresql-license:
    r4 large xlarge 2xlarge 4xlarge 8xlarge 16xlarge | r5 large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge
    24xlarge | r6g large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge | r6gd xlarge 2xlarge 4xlarge 8xlarge
    12xlarge 16xlarge | r6i large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 32xlarge | r6id 24xlarge
    32xlarge | r7g large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge | r7i large xlarge 2xlarge 4xlarge 8xlarge
    12xlarge 16xlarge 24xlarge 48xlarge | r8a large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge
    48xlarge | r8g large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 48xlarge | r8gd xlarge 2xlarge
    4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 48xlarge | r9g large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge
    24xlarge 48xlarge | t3 medium large | t4g medium large | x2g large xlarge 2xlarge 4xlarge 8xlarge 12xlarge
    16xlarge
db2-ae bring-your-own-license:
    m6i large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 32xlarge | m6idn 2xlarge 4xlarge 8xlarge
    12xlarge 16xlarge 24xlarge 32xlarge | m6in large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge
    32xlarge | m7i large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 48xlarge | r6i large xlarge
    2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 32xlarge | r6idn 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge
    24xlarge 32xlarge | r6in large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 32xlarge | r7i large
    xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 48xlarge | t3 small medium large xlarge 2xlarge |
    x2iedn xlarge 2xlarge 4xlarge 8xlarge 16xlarge 24xlarge 32xlarge
db2-ae marketplace-license:
    m6i large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 32xlarge | m6idn 2xlarge 4xlarge 8xlarge
    12xlarge 16xlarge 24xlarge 32xlarge | m6in large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge
    32xlarge | m7i large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 48xlarge | r6i large xlarge
    2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 32xlarge | r6idn 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge
    24xlarge 32xlarge | r6in large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 32xlarge | r7i large
    xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 48xlarge | t3 small medium large xlarge 2xlarge |
    x2iedn xlarge 2xlarge 4xlarge 8xlarge 16xlarge 24xlarge 32xlarge
db2-ce bring-your-own-license:
    m7i large | t3 small medium large
db2-se bring-your-own-license:
    m6i large xlarge 2xlarge 4xlarge 8xlarge | m6idn large xlarge 2xlarge 4xlarge 8xlarge | m6in large xlarge
    2xlarge 4xlarge 8xlarge | m7i large xlarge 2xlarge 4xlarge 8xlarge | r6i large xlarge 2xlarge 4xlarge | r6idn
    large xlarge 2xlarge 4xlarge | r6in large xlarge 2xlarge 4xlarge | r7i large xlarge 2xlarge 4xlarge | t3 small
    medium large xlarge 2xlarge | x2iedn xlarge
db2-se marketplace-license:
    m6i large xlarge 2xlarge 4xlarge 8xlarge | m6idn large xlarge 2xlarge 4xlarge 8xlarge | m6in large xlarge
    2xlarge 4xlarge 8xlarge | m7i large xlarge 2xlarge 4xlarge 8xlarge | r6i large xlarge 2xlarge 4xlarge | r6idn
    large xlarge 2xlarge 4xlarge | r6in large xlarge 2xlarge 4xlarge | r7i large xlarge 2xlarge 4xlarge | t3 small
    medium large xlarge 2xlarge | x2iedn xlarge
mariadb general-public-license:
    m3 medium large xlarge 2xlarge | m4 large xlarge 2xlarge 4xlarge 10xlarge 16xlarge | m5 large xlarge 2xlarge
    4xlarge 8xlarge 12xlarge 16xlarge 24xlarge | m5d large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge
    | m6g large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge | m6gd large xlarge 2xlarge 4xlarge 8xlarge
    12xlarge 16xlarge | m6i large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 32xlarge | m6id large
    xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 32xlarge | m6idn large xlarge 2xlarge 4xlarge 8xlarge
    12xlarge 16xlarge 24xlarge 32xlarge | m6in large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge
    32xlarge | m7g large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge | m7i large xlarge 2xlarge 4xlarge 8xlarge
    12xlarge 16xlarge 24xlarge 48xlarge | m8a large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge
    48xlarge | m8g large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 48xlarge | m8gd large xlarge
    2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 48xlarge | m9g large xlarge 2xlarge 4xlarge 8xlarge 12xlarge
    16xlarge 24xlarge 48xlarge | r3 large xlarge 2xlarge 4xlarge 8xlarge | r4 large xlarge 2xlarge 4xlarge 8xlarge
    16xlarge | r5 large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge | r5b large xlarge 2xlarge 4xlarge
    8xlarge 12xlarge 16xlarge 24xlarge | r5d large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge | r6g
    large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge | r6gd large xlarge 2xlarge 4xlarge 8xlarge 12xlarge
    16xlarge | r6i large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 32xlarge | r6id large xlarge
    2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 32xlarge | r6idn large xlarge 2xlarge 4xlarge 8xlarge
    12xlarge 16xlarge 24xlarge 32xlarge | r6in large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge
    32xlarge | r7g large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge | r7i large xlarge 2xlarge 4xlarge 8xlarge
    12xlarge 16xlarge 24xlarge 48xlarge | r8a large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge
    48xlarge | r8g large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 48xlarge | r8gd large xlarge
    2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 48xlarge | r9g large xlarge 2xlarge 4xlarge 8xlarge 12xlarge
    16xlarge 24xlarge 48xlarge | t2 micro small medium large xlarge 2xlarge | t3 micro small medium large xlarge
    2xlarge | t4g micro small medium large xlarge 2xlarge | x2g large xlarge 2xlarge 4xlarge 8xlarge 12xlarge
    16xlarge | x2iedn xlarge 2xlarge 4xlarge 8xlarge 16xlarge 24xlarge 32xlarge
mysql general-public-license:
    m1 small medium large xlarge | m2 xlarge 2xlarge 4xlarge | m3 medium large xlarge 2xlarge | m4 large xlarge
    2xlarge 4xlarge 10xlarge 16xlarge | m5 large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge | m5d
    large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge | m6g large xlarge 2xlarge 4xlarge 8xlarge
    12xlarge 16xlarge | m6gd large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge | m6i large xlarge 2xlarge
    4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 32xlarge | m6id large xlarge 2xlarge 4xlarge 8xlarge 12xlarge
    16xlarge 24xlarge 32xlarge | m6idn large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 32xlarge |
    m6in large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 32xlarge | m7g large xlarge 2xlarge 4xlarge
    8xlarge 12xlarge 16xlarge | m7i large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 48xlarge | m8a
    large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 48xlarge | m8g large xlarge 2xlarge 4xlarge
    8xlarge 12xlarge 16xlarge 24xlarge 48xlarge | m8gd large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge
    24xlarge 48xlarge | m9g large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 48xlarge | r3 large
    xlarge 2xlarge 4xlarge 8xlarge | r4 large xlarge 2xlarge 4xlarge 8xlarge 16xlarge | r5 large xlarge 2xlarge
    4xlarge 8xlarge 12xlarge 16xlarge 24xlarge | r5b large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge
    | r5d large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge | r6g large xlarge 2xlarge 4xlarge 8xlarge
    12xlarge 16xlarge | r6gd large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge | r6i large xlarge 2xlarge
    4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 32xlarge | r6id large xlarge 2xlarge 4xlarge 8xlarge 12xlarge
    16xlarge 24xlarge 32xlarge | r6idn large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 32xlarge |
    r6in large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 32xlarge | r7g large xlarge 2xlarge 4xlarge
    8xlarge 12xlarge 16xlarge | r7i large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 48xlarge | r8a
    large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 48xlarge | r8g large xlarge 2xlarge 4xlarge
    8xlarge 12xlarge 16xlarge 24xlarge 48xlarge | r8gd large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge
    24xlarge 48xlarge | r9g large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 48xlarge | t1 micro | t2
    micro small medium large xlarge 2xlarge | t3 micro small medium large xlarge 2xlarge | t4g micro small medium
    large xlarge 2xlarge | x2g large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge | x2iedn xlarge 2xlarge
    4xlarge 8xlarge 16xlarge 24xlarge 32xlarge
oracle-ee bring-your-own-license:
    m3 medium large xlarge 2xlarge | m4 large xlarge 2xlarge 4xlarge 10xlarge 16xlarge | m5 large xlarge 2xlarge
    4xlarge 8xlarge 12xlarge 16xlarge 24xlarge | m5d large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge
    | m6i large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 32xlarge metal | m6id large xlarge 2xlarge
    4xlarge 8xlarge 12xlarge 16xlarge 24xlarge metal 32xlarge | m6in large xlarge 2xlarge 4xlarge 8xlarge 12xlarge
    16xlarge 24xlarge 32xlarge metal | m7i large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge metal-24xl
    24xlarge metal-48xl 48xlarge | m8i large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 32xlarge
    metal-48xl 48xlarge metal-96xl | r3 large xlarge 2xlarge 4xlarge | r4 large xlarge 2xlarge 4xlarge 8xlarge
    16xlarge | r5 large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge | r5d large xlarge 2xlarge 4xlarge
    8xlarge 12xlarge 16xlarge 24xlarge | r6i large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge
    32xlarge metal | r6id large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge metal 32xlarge | r6in
    large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge metal 32xlarge | r7i large xlarge 2xlarge
    4xlarge 8xlarge 12xlarge 16xlarge 24xlarge metal-24xl metal-48xl 48xlarge | r8i large xlarge 2xlarge 4xlarge
    8xlarge 12xlarge 16xlarge 24xlarge 32xlarge 48xlarge metal-48xl metal-96xl | t2 micro small medium large xlarge
    2xlarge | t3 small medium large xlarge 2xlarge | x1 16xlarge 32xlarge | x1e xlarge 2xlarge 4xlarge 8xlarge
    16xlarge 32xlarge | x2idn 16xlarge 24xlarge 32xlarge metal | x2iedn xlarge 2xlarge 4xlarge 8xlarge 16xlarge
    24xlarge metal 32xlarge | x2iezn 2xlarge 4xlarge 6xlarge 8xlarge metal 12xlarge | z1d large xlarge 2xlarge
    3xlarge 6xlarge 12xlarge
oracle-se2 bring-your-own-license:
    m3 medium large xlarge 2xlarge | m4 large xlarge 2xlarge 4xlarge | m5 large xlarge 2xlarge 4xlarge | m5d large
    xlarge 2xlarge 4xlarge | m6i large xlarge 2xlarge 4xlarge 32xlarge metal | m6id large xlarge 2xlarge 4xlarge
    metal | m6in large xlarge 2xlarge 4xlarge | m7i large xlarge 2xlarge 4xlarge metal-24xl metal-48xl | m8i large
    xlarge 2xlarge 4xlarge metal-48xl metal-96xl | r3 large xlarge 2xlarge 4xlarge | r4 large xlarge 2xlarge 4xlarge
    | r5 large xlarge 2xlarge 4xlarge | r5b large xlarge 2xlarge 4xlarge | r5d large xlarge 2xlarge 4xlarge | r6i
    large xlarge 2xlarge 4xlarge 32xlarge metal | r6id large xlarge 2xlarge 4xlarge metal | r6in large xlarge
    2xlarge 4xlarge | r7i large xlarge 2xlarge 4xlarge metal-24xl metal-48xl | r8i large xlarge 2xlarge 4xlarge
    metal-48xl metal-96xl | t2 micro small medium large xlarge 2xlarge | t3 small medium large xlarge 2xlarge | x1e
    xlarge 2xlarge 4xlarge | x2idn metal | x2iedn xlarge 2xlarge 4xlarge metal | x2iezn 2xlarge 4xlarge metal | z1d
    large xlarge 2xlarge 3xlarge
oracle-se2 license-included:
    m3 medium large xlarge 2xlarge | m4 large xlarge 2xlarge 4xlarge | m5 large xlarge 2xlarge 4xlarge | m8i large
    xlarge 2xlarge 4xlarge | r3 large xlarge 2xlarge 4xlarge | r4 large xlarge 2xlarge 4xlarge | r5 large xlarge
    2xlarge 4xlarge | r6i large xlarge 2xlarge 4xlarge | r8i large xlarge 2xlarge 4xlarge | t2 micro small medium
    large xlarge 2xlarge | t3 small medium large xlarge 2xlarge | x2iedn 4xlarge
postgres postgresql-license:
    m1 small medium large xlarge | m2 xlarge 2xlarge 4xlarge | m3 medium large xlarge 2xlarge | m4 large xlarge
    2xlarge 4xlarge 10xlarge 16xlarge | m5 large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge | m5d
    large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge | m6g large xlarge 2xlarge 4xlarge 8xlarge
    12xlarge 16xlarge | m6gd large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge | m6i large xlarge 2xlarge
    4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 32xlarge | m6id large xlarge 2xlarge 4xlarge 8xlarge 12xlarge
    16xlarge 24xlarge 32xlarge | m6idn large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 32xlarge |
    m6in large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 32xlarge | m7g large xlarge 2xlarge 4xlarge
    8xlarge 12xlarge 16xlarge | m7i large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 48xlarge | m8a
    large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 48xlarge | m8g large xlarge 2xlarge 4xlarge
    8xlarge 12xlarge 16xlarge 24xlarge 48xlarge | m8gd large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge
    24xlarge 48xlarge | m9g large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 48xlarge | r3 large
    xlarge 2xlarge 4xlarge 8xlarge | r4 large xlarge 2xlarge 4xlarge 8xlarge 16xlarge | r5 large xlarge 2xlarge
    4xlarge 8xlarge 12xlarge 16xlarge 24xlarge | r5b large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge
    | r5d large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge | r6g large xlarge 2xlarge 4xlarge 8xlarge
    12xlarge 16xlarge | r6gd large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge | r6i large xlarge 2xlarge
    4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 32xlarge | r6id large xlarge 2xlarge 4xlarge 8xlarge 12xlarge
    16xlarge 24xlarge 32xlarge | r6idn large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 32xlarge |
    r6in large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 32xlarge | r7g large xlarge 2xlarge 4xlarge
    8xlarge 12xlarge 16xlarge | r7i large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 48xlarge | r8a
    large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 48xlarge | r8g large xlarge 2xlarge 4xlarge
    8xlarge 12xlarge 16xlarge 24xlarge 48xlarge | r8gd large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge
    24xlarge 48xlarge | r9g large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 48xlarge | t1 micro | t2
    micro small medium large xlarge 2xlarge | t3 micro small medium large xlarge 2xlarge | t4g micro small medium
    large xlarge 2xlarge | x2g large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge | x2iedn xlarge 2xlarge
    4xlarge 8xlarge 16xlarge 24xlarge 32xlarge
sqlserver-dev-ee bring-your-own-license:
    m6i xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 32xlarge | m7i xlarge 2xlarge 4xlarge 8xlarge
    12xlarge 16xlarge 24xlarge 48xlarge | m8a large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge | m8i large
    xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 32xlarge 48xlarge 96xlarge | m8id large xlarge 2xlarge
    4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 32xlarge 48xlarge 96xlarge | r6i xlarge 2xlarge 4xlarge 8xlarge
    12xlarge 16xlarge 24xlarge 32xlarge | r7i xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 48xlarge |
    r8a large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge | r8i large xlarge 2xlarge 4xlarge 8xlarge 12xlarge
    16xlarge 24xlarge 32xlarge 48xlarge 96xlarge | r8id large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge
    24xlarge 32xlarge 48xlarge 96xlarge | x2m xlarge 2xlarge 4xlarge 8xlarge 16xlarge 24xlarge 32xlarge
sqlserver-dev-se bring-your-own-license:
    m7i large xlarge 2xlarge 4xlarge 8xlarge 12xlarge | m8a large xlarge 2xlarge 4xlarge 8xlarge 12xlarge | m8i
    large xlarge 2xlarge 4xlarge 8xlarge 12xlarge | m8id large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge |
    r7i large xlarge 2xlarge 4xlarge 8xlarge 12xlarge | r8a large xlarge 2xlarge 4xlarge 8xlarge 12xlarge | r8i
    large xlarge 2xlarge 4xlarge 8xlarge 12xlarge | r8id large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge |
    x2m xlarge 2xlarge 4xlarge 8xlarge
sqlserver-ee bring-your-own-media:
    m7i xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 48xlarge | m8a xlarge 2xlarge 4xlarge 8xlarge
    12xlarge 16xlarge | m8i xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 32xlarge 48xlarge 96xlarge |
    m8id xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 32xlarge 48xlarge 96xlarge | r7i xlarge 2xlarge
    4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 48xlarge | r8a xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge | r8i
    xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 32xlarge 48xlarge 96xlarge | r8id xlarge 2xlarge
    4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 32xlarge 48xlarge 96xlarge | x2m xlarge 2xlarge 4xlarge 8xlarge
    16xlarge 24xlarge 32xlarge
sqlserver-ee license-included:
    m4 xlarge 2xlarge 4xlarge 10xlarge 16xlarge | m5 xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge | m5d
    xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge | m6i xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge
    24xlarge 32xlarge | m7i xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 48xlarge | m8a xlarge 2xlarge
    4xlarge 8xlarge 12xlarge 16xlarge | m8i xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 32xlarge
    48xlarge 96xlarge | m8id xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 32xlarge 48xlarge 96xlarge |
    r4 xlarge 2xlarge 4xlarge 8xlarge 16xlarge | r5 xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge | r5b
    xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge | r5d xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge
    24xlarge | r6i xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 32xlarge | r7i xlarge 2xlarge 4xlarge
    8xlarge 12xlarge 16xlarge 24xlarge 48xlarge | r8a xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge | r8i xlarge
    2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge 32xlarge 48xlarge 96xlarge | r8id xlarge 2xlarge 4xlarge
    8xlarge 12xlarge 16xlarge 24xlarge 32xlarge 48xlarge 96xlarge | t3 xlarge 2xlarge | x1 16xlarge 32xlarge | x1e
    xlarge 2xlarge 4xlarge 8xlarge 16xlarge 32xlarge | x2iedn xlarge 2xlarge 4xlarge 8xlarge 16xlarge 24xlarge
    32xlarge | x2m xlarge 2xlarge 4xlarge 8xlarge 16xlarge 24xlarge 32xlarge | z1d xlarge 2xlarge 3xlarge 6xlarge
    12xlarge
sqlserver-ex license-included:
    t2 micro small medium | t3 micro small medium large xlarge
sqlserver-se bring-your-own-media:
    m7i large xlarge 2xlarge 4xlarge 8xlarge 12xlarge | m8a large xlarge 2xlarge 4xlarge 8xlarge 12xlarge | m8i
    large xlarge 2xlarge 4xlarge 8xlarge 12xlarge | m8id large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge |
    r7i large xlarge 2xlarge 4xlarge 8xlarge 12xlarge | r8a large xlarge 2xlarge 4xlarge 8xlarge 12xlarge | r8i
    large xlarge 2xlarge 4xlarge 8xlarge 12xlarge | r8id large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge |
    x2m xlarge 2xlarge 4xlarge 8xlarge
sqlserver-se license-included:
    m4 large xlarge 2xlarge 4xlarge 10xlarge 16xlarge | m5 large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge
    24xlarge | m5d large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge | m6i large xlarge 2xlarge
    4xlarge 8xlarge | m7i large xlarge 2xlarge 4xlarge 8xlarge 12xlarge | m8a large xlarge 2xlarge 4xlarge 8xlarge
    12xlarge | m8i large xlarge 2xlarge 4xlarge 8xlarge 12xlarge | m8id large xlarge 2xlarge 4xlarge 8xlarge
    12xlarge 16xlarge | r3 large | r4 large xlarge 2xlarge 4xlarge 8xlarge 16xlarge | r5 large xlarge 2xlarge
    4xlarge 8xlarge 12xlarge 16xlarge 24xlarge | r5b large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge
    | r5d large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge | r6i large xlarge 2xlarge 4xlarge 8xlarge
    | r7i large xlarge 2xlarge 4xlarge 8xlarge 12xlarge | r8a large xlarge 2xlarge 4xlarge 8xlarge 12xlarge | r8i
    large xlarge 2xlarge 4xlarge 8xlarge 12xlarge | r8id large xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge | t3
    xlarge 2xlarge | x1 16xlarge 32xlarge | x1e xlarge 2xlarge 4xlarge 8xlarge 16xlarge 32xlarge | x2iedn xlarge
    2xlarge 4xlarge 8xlarge | x2m xlarge 2xlarge 4xlarge 8xlarge | z1d large xlarge 2xlarge 3xlarge 6xlarge 12xlarge
sqlserver-web license-included:
    m4 large xlarge 2xlarge 4xlarge | m5 large xlarge 2xlarge 4xlarge | m5d large xlarge 2xlarge 4xlarge | m6i large
    xlarge 2xlarge 4xlarge | m7i large xlarge 2xlarge 4xlarge | m8a large xlarge 2xlarge 4xlarge 8xlarge | m8i large
    xlarge 2xlarge 4xlarge 8xlarge | m8id large xlarge 2xlarge 4xlarge 8xlarge | r3 large | r4 large xlarge 2xlarge
    | r5 large xlarge 2xlarge 4xlarge | r5b large xlarge 2xlarge 4xlarge | r5d large xlarge 2xlarge 4xlarge | r6i
    large xlarge 2xlarge 4xlarge | r7i large xlarge 2xlarge 4xlarge | r8a large xlarge 2xlarge 4xlarge 8xlarge | r8i
    large xlarge 2xlarge 4xlarge 8xlarge | r8id large xlarge 2xlarge 4xlarge 8xlarge | t2 small medium | t3 small
    medium large xlarge 2xlarge | z1d large xlarge 2xlarge 3xlarge
"""


def _offered():
    """{(engine, licence model): {family: [classes, smallest first]}} of OFFERED."""
    table, bodies, key = {}, {}, None
    for line in OFFERED.strip().splitlines():
        if not line.startswith(" "):
            key = tuple(line.rstrip(":").split())
            bodies[key] = []
        else:
            bodies[key].append(line.strip())
    for key, body in bodies.items():
        table[key] = {}
        for entry in " ".join(body).split("|"):
            family, *sizes = entry.split()
            table[key][f"db.{family}"] = [f"db.{family}.{size}" for size in sizes]
    return table


OFFERS = _offered()


def _answers(engine):
    """The orderable options of *engine*, every licence model (AWS answers them all when the
    request names none): {(engine, model): [(class, Multi-AZ capable)]}."""
    return {key: [(klass, True) for classes in families.values() for klass in classes]
            for key, families in OFFERS.items() if key[0] == engine}


def _rds002(dbs, answers=None, cpu=0.5, error=None, errors_expected=0):
    """rds-002 on *dbs* at *cpu* % CPU. DescribeOrderableDBInstanceOptions answers *answers*
    ({(engine, licence model): [(class, Multi-AZ capable)]}) filtered as AWS does: by Engine,
    and by LicenseModel when the request names one; *error* raised instead when given.
    Returns (findings, the orderable requests)."""
    mod = importlib.import_module("kosty.providers.aws.services.rds.check_oversized_instances")
    calls = []

    def paginate(**kw):
        calls.append(kw)
        if error is not None:
            raise error
        options = [{"DBInstanceClass": klass, "Engine": engine, "LicenseModel": model, "MultiAZCapable": multi_az}
                   for (engine, model), classes in (answers or {}).items()
                   if engine == kw.get("Engine") and kw.get("LicenseModel") in (None, model)
                   for klass, multi_az in classes]
        return iter([{"OrderableDBInstanceOptions": options}])

    def get_paginator(operation):
        paginator = MagicMock()
        if operation == "describe_orderable_db_instance_options":
            paginator.paginate.side_effect = paginate
        else:
            paginator.paginate.return_value = iter([])
        return paginator

    rds = MagicMock()
    rds.get_paginator.side_effect = get_paginator
    session = MagicMock()
    session.client.return_value = rds
    with ExitStack() as stack:
        stack.enter_context(patch.object(mod, "iter_items", side_effect=lambda *a, **k: iter(dbs)))
        stack.enter_context(patch.object(mod, "get_account_id", return_value=ACCOUNT_ID))
        stack.enter_context(patch.object(mod, "metric_values",
                                         side_effect=lambda cw, queries, *a, **k: {q[0]: [cpu] for q in queries}))
        stack.enter_context(patch.object(mod, "blue_green_members", return_value={}))
        errors = stack.enter_context(collect_contained_errors("check_oversized_instances", "us-east-1"))
        findings = mod.check_oversized_instances(session=session, region="us-east-1")
    assert len(errors.messages) == errors_expected, errors.messages
    return findings, calls


def _dbs(engine, model, classes, **extra):
    return [_db(engine, klass, DBInstanceIdentifier=f"db{i}", LicenseModel=model,
                DBInstanceArn=f"arn:aws:rds:us-east-1:{ACCOUNT_ID}:db:db{i}", **extra)
            for i, klass in enumerate(classes)]


def _units(klass):
    family, _, size = klass.rpartition(".")
    units = _pricing._size_units(size)
    return _pricing._METAL_UNITS.get(family.split(".")[-1]) if units is None and size == "metal" else units


def _expected_target(klass, classes):
    """The largest class of *classes* smaller than *klass* (at one size, the virtualized one
    rather than the metal one), None when there is none."""
    smaller = [c for c in classes if _units(c) < _units(klass)]
    if not smaller:
        return None
    top = max(_units(c) for c in smaller)
    return sorted((c for c in smaller if _units(c) == top), key=lambda c: ("metal" in c, c))[0]


THROTTLED = ClientError({"Error": {"Code": "Throttling", "Message": "Rate exceeded"}},
                        "DescribeOrderableDBInstanceOptions")


# --------------------------------------------------------------------------
# 1. rds-002: a smaller class the engine and its licence model offer
# --------------------------------------------------------------------------

# the orderable classes answered (filtered by licence model), none answered (the price
# list's), or the call failing (the price list's, the error recorded)
PATHS = [("answered", {}), ("none answered", {"answers": {}}),
         ("error", {"answers": {}, "error": THROTTLED, "errors_expected": 1})]


@pytest.mark.parametrize("path,kwargs", PATHS, ids=[p[0] for p in PATHS])
def test_auditor_repro_se2_licence_included_x2iedn(path, kwargs):
    """SE2 licence-included offers db.x2iedn in 4xlarge only: the smallest of its family there,
    not downsized (3.13.1 before: "downsize to db.x2iedn.2xlarge" $6,110.10, family-scaled)."""
    kwargs = dict({"answers": _answers("oracle-se2")}, **kwargs)
    findings, _calls = _rds002(_dbs("oracle-se2", "license-included", ["db.x2iedn.4xlarge"]), **kwargs)
    assert findings == []


@pytest.mark.parametrize("path,kwargs", PATHS, ids=[p[0] for p in PATHS])
@pytest.mark.parametrize("klass,target,saving", [
    # SE2 bring-your-own-license: up to 4xlarge, then 32xlarge / metal only
    ("db.r6i.32xlarge", "db.r6i.4xlarge", round(_month(14.912) - _month(1.864), 2)),
    ("db.m7i.metal-24xl", "db.m7i.4xlarge", round(_month(6.408) - _month(1.424), 2)),
    ("db.r6i.metal", "db.r6i.4xlarge", round(_month(11.184) - _month(1.864), 2)),
    ("db.m7i.metal-48xl", "db.m7i.metal-24xl", round(_month(12.816) - _month(6.408), 2)),
    ("db.r6i.4xlarge", "db.r6i.2xlarge", round(_month(1.864) - _month(0.932), 2)),
])
def test_auditor_repro_se2_byol(path, kwargs, klass, target, saving):
    kwargs = dict({"answers": _answers("oracle-se2")}, **kwargs)
    [finding], _calls = _rds002(_dbs("oracle-se2", "bring-your-own-license", [klass]), **kwargs)
    assert finding.risk.startswith(f"Low CPU — downsize to {target}")
    assert finding.monthly_savings == saving > 0


def test_skipped_sizes_are_said():
    """A smaller class that is not the family's next size: the risk says why."""
    [finding], _calls = _rds002(_dbs("oracle-se2", "bring-your-own-license", ["db.r6i.32xlarge"]),
                                answers=_answers("oracle-se2"))
    assert finding.risk == ("Low CPU — downsize to db.r6i.4xlarge (the next smaller class oracle-se2 offers"
                            " with bring-your-own-license)")
    [finding], _calls = _rds002(_dbs("oracle-se2", None, ["db.r6i.32xlarge"]), answers=_answers("oracle-se2"))
    assert finding.risk == ("Low CPU — downsize to db.r6i.4xlarge (the next smaller class oracle-se2 offers)")
    [finding], _calls = _rds002(_dbs("oracle-ee", "bring-your-own-license", ["db.r6i.32xlarge"]),
                                answers=_answers("oracle-ee"))
    assert finding.risk == "Low CPU — downsize to db.r6i.24xlarge"


def test_orderable_request_names_the_licence_model():
    _findings, calls = _rds002(_dbs("oracle-se2", "license-included", ["db.r5.2xlarge"])
                               + _dbs("oracle-se2", "bring-your-own-license", ["db.r5.4xlarge"]),
                               answers=_answers("oracle-se2"))
    assert sorted(calls, key=str) == [
        {"Engine": "oracle-se2", "EngineVersion": "16.4", "LicenseModel": "bring-your-own-license"},
        {"Engine": "oracle-se2", "EngineVersion": "16.4", "LicenseModel": "license-included"}]
    # no licence model: none named (every licence model answered)
    _findings, calls = _rds002(_dbs("mysql", None, ["db.r5.2xlarge"]), answers=_answers("mysql"))
    assert calls == [{"Engine": "mysql", "EngineVersion": "16.4"}]


def test_one_request_per_engine_version_and_licence_model():
    _findings, calls = _rds002(_dbs("mysql", "general-public-license", ["db.r5.2xlarge", "db.r5.4xlarge"]),
                               answers=_answers("mysql"))
    assert len(calls) == 1


MAZ = {("mysql", "general-public-license"): [("db.r5.large", True), ("db.r5.xlarge", True),
                                             ("db.r5.2xlarge", False), ("db.r5.4xlarge", True)]}


def test_multi_az_instance_moves_to_a_multi_az_class():
    """DescribeOrderableDBInstanceOptions MultiAZCapable: a Multi-AZ instance only moves to a
    class offered Multi-AZ (one row per storage type: Multi-AZ when any row says so)."""
    [single], _calls = _rds002(_dbs("mysql", "general-public-license", ["db.r5.4xlarge"]), answers=MAZ)
    assert single.risk == "Low CPU — downsize to db.r5.2xlarge"
    [multi], _calls = _rds002(_dbs("mysql", "general-public-license", ["db.r5.4xlarge"], MultiAZ=True), answers=MAZ)
    assert multi.risk == ("Low CPU — downsize to db.r5.xlarge (Multi-AZ: both instances) (the next smaller Multi-AZ"
                          " class mysql offers with general-public-license)")
    rows = {("mysql", "general-public-license"): MAZ[("mysql", "general-public-license")] + [("db.r5.2xlarge", True)]}
    [multi], _calls = _rds002(_dbs("mysql", "general-public-license", ["db.r5.4xlarge"], MultiAZ=True), answers=rows)
    assert multi.risk.startswith("Low CPU — downsize to db.r5.2xlarge")
    rows = {("mysql", "general-public-license"): [("db.r5.2xlarge", True)] + MAZ[("mysql", "general-public-license")]}
    [multi], _calls = _rds002(_dbs("mysql", "general-public-license", ["db.r5.4xlarge"], MultiAZ=True), answers=rows)
    assert multi.risk.startswith("Low CPU — downsize to db.r5.2xlarge")   # a later row does not undo it
    # no smaller Multi-AZ class: the smallest one offered Multi-AZ, not downsized
    only = {("mysql", "general-public-license"): [("db.r5.large", False), ("db.r5.xlarge", True)]}
    assert _rds002(_dbs("mysql", "general-public-license", ["db.r5.xlarge"], MultiAZ=True), answers=only)[0] == []
    [single], _calls = _rds002(_dbs("mysql", "general-public-license", ["db.r5.xlarge"]), answers=only)
    assert single.risk == "Low CPU — downsize to db.r5.large"


def test_class_of_unknown_size_is_never_a_smaller_class():
    """A class whose size kosty cannot compare (a bare metal of a family without a known
    largest size) is not taken for a smaller one: the large is the smallest, not downsized."""
    answers = {("mysql", "general-public-license"): [("db.zz9.large", True), ("db.zz9.metal", True),
                                                     ("db.zz9.xlarge", True)]}
    assert _rds002(_dbs("mysql", "general-public-license", ["db.zz9.large"]), answers=answers)[0] == []
    [finding], _calls = _rds002(_dbs("mysql", "general-public-license", ["db.zz9.xlarge"]), answers=answers)
    assert finding.risk.startswith("Low CPU — downsize to db.zz9.large")


def test_downsize_to_without_a_target_saves_nothing():
    assert _pricing.downsize_to("db.r5.2xlarge", None, lambda klass: 10.0 if klass else 4.0) == 0.0
    assert _pricing.downsize_to("db.r5.2xlarge", "db.r5.xlarge", lambda klass: 10.0) == 0.0
    assert _pricing.downsize_to("db.r5.2xlarge", "db.r5.xlarge", {"db.r5.2xlarge": 10.0, "db.r5.xlarge": 4.0}.get) == 6.0
    assert _pricing.downsize("db.r5.2xlarge", {"db.r5.2xlarge": 10.0, "db.r5.xlarge": 4.0}.get) == (6.0, "db.r5.xlarge")


def test_option_without_multi_az_capable_counts_as_capable():
    answers = {("mysql", "general-public-license"): [("db.r5.large", None), ("db.r5.xlarge", None)]}
    [finding], _calls = _rds002(_dbs("mysql", "general-public-license", ["db.r5.xlarge"], MultiAZ=True),
                                answers=answers)
    assert finding.risk.startswith("Low CPU — downsize to db.r5.large")


@pytest.mark.parametrize("cpu,reported", [(4.9, True), (5.0, False), (19.9, False)])
def test_a_target_much_smaller_must_take_the_load(cpu, reported):
    """db.r6i.32xlarge to db.r6i.4xlarge is 1/8 of the size: its CPU would be 8x the
    instance's; reported while that stays under twice the threshold (what the next size, half,
    allows)."""
    findings, _calls = _rds002(_dbs("oracle-se2", "bring-your-own-license", ["db.r6i.32xlarge"]),
                               answers=_answers("oracle-se2"), cpu=cpu)
    assert bool(findings) is reported


def test_next_size_at_the_threshold_is_still_reported():
    [finding], _calls = _rds002(_dbs("mysql", "general-public-license", ["db.r5.4xlarge"]),
                                answers=_answers("mysql"), cpu=19.9)
    assert finding.risk == "Low CPU — downsize to db.r5.2xlarge"


def test_class_without_a_comparable_size_is_still_reported_without_saving():
    """Oracle's db.r5.2xlarge.tpc2.mem4x: no smaller class known, no saving (lot 178)."""
    answers = {("oracle-ee", "bring-your-own-license"): [("db.r5.large.tpc1.mem2x", True),
                                                         ("db.r5.2xlarge.tpc2.mem4x", True)]}
    [finding], _calls = _rds002(_dbs("oracle-ee", "bring-your-own-license", ["db.r5.2xlarge.tpc2.mem4x"]),
                                answers=answers)
    assert finding.monthly_savings == 0
    assert finding.risk == ("Low CPU — downsize to a smaller class (no smaller class known in its family:"
                            " no saving computed)")


@pytest.mark.parametrize("engine,model", sorted(OFFERS))
@pytest.mark.parametrize("path", ["answered", "price list"])
def test_every_offered_class_moves_to_an_offered_class(engine, model, path):
    """Every class the price list offers for an engine and licence model: rds-002 moves it to
    the largest smaller class of its family offered with that licence model, never to a class
    it does not offer, never with a negative saving; the smallest is not downsized. With the
    orderable classes answered (every licence model of the engine), and without them (the
    price list's, kosty's own tables)."""
    families = OFFERS[(engine, model)]
    classes = [klass for family in families.values() for klass in family]
    findings, _calls = _rds002(_dbs(engine, model, classes),
                               answers=_answers(engine) if path == "answered" else {})
    found = {f.resource_id: f for f in findings}
    for i, klass in enumerate(classes):
        target = _expected_target(klass, families[klass.rpartition(".")[0]])
        finding = found.get(f"db{i}")
        if target is None:
            assert finding is None, (klass, finding and finding.risk)
            continue
        assert finding is not None, klass
        assert finding.risk.startswith(f"Low CPU — downsize to {target}"), (klass, finding.risk)
        assert finding.monthly_savings >= 0, klass


@pytest.mark.parametrize("engine,model", [("oracle-se2-cdb", "license-included"),
                                          ("oracle-se2-cdb", "bring-your-own-license"),
                                          ("oracle-se2", None), (" Oracle-SE2 ", "License-Included")])
def test_price_list_classes_of_the_other_spellings(engine, model):
    """Without the orderable classes: the -cdb engine as its engine (the price list does not
    tell them apart); no licence model priced (and offered) as licence-included."""
    families = OFFERS[("oracle-se2", (model or "license-included").lower())]
    classes = [klass for family in families.values() for klass in family]
    findings, _calls = _rds002(_dbs(engine, model, classes), answers={})
    found = {f.resource_id: f for f in findings}
    for i, klass in enumerate(classes):
        target = _expected_target(klass, families[klass.rpartition(".")[0]])
        if target is None:
            assert f"db{i}" not in found, klass
        else:
            assert found[f"db{i}"].risk.startswith(f"Low CPU — downsize to {target}"), klass


def test_unknown_engine_keeps_the_family_ladder():
    [finding], _calls = _rds002(_dbs("mysql", None, ["db.r6i.32xlarge"]), answers={})
    assert finding.risk == "Low CPU — downsize to db.r6i.24xlarge"


# --------------------------------------------------------------------------
# 2. Multi-AZ SQL Server: the standby's Windows licence fee is billed
# --------------------------------------------------------------------------

def test_rds_004_standby_saves_its_windows_fee():
    """The audit's example: a licence-included Enterprise db.m7i.xlarge's standby, its instance
    $259.88 and its Windows fee (4 vCPUs) $134.32."""
    [finding] = _rds("check_multi_az_non_prod", _db("sqlserver-ee", "db.m7i.xlarge", MultiAZ=True,
                                                     LicenseModel="license-included"))
    assert finding.monthly_savings == round(259.88 + 134.32, 2) == 394.2
    assert finding.risk == "The standby doubles the instance cost for dev/test HA: Single-AZ saves one instance"


def test_rds_001_multi_az_counts_both_windows_fees():
    [finding] = _rds("check_idle_instances", _db("sqlserver-ee", "db.m7i.xlarge", MultiAZ=True,
                                                  LicenseModel="license-included"))
    assert finding.monthly_savings == round(2 * _month(0.356) + 2 * _month(0.046 * 4) + _month(0.375 * 4), 2) \
        == 1883.4
    assert finding.risk == "Idle database: its whole cost is the saving (Multi-AZ: both instances)"


def test_rds_003_multi_az_counts_both_windows_fees():
    [finding] = _rds("check_unused_read_replicas", _db("sqlserver-se", "db.r8i.2xlarge", MultiAZ=True,
                                                        LicenseModel="license-included",
                                                        ReadReplicaSourceDBInstanceIdentifier="prod-db"))
    assert finding.monthly_savings == round(2 * 730.0 + 2 * _month(0.046 * 4) + _month(0.12 * 4), 2) == 2079.04
    assert finding.risk == "A replica nobody reads from: its whole instance cost is the saving (Multi-AZ: both instances)"


def test_rds_002_multi_az_difference_counts_both_windows_fees():
    """db.m7i.4xlarge (8 vCPUs) to db.m7i.2xlarge (4): both instances and both Windows fees,
    the SQL Server licence once."""
    [finding] = _rds("check_oversized_instances", _db("sqlserver-ee", "db.m7i.4xlarge", MultiAZ=True,
                                                       LicenseModel="license-included"))
    assert finding.monthly_savings == round(2 * (_month(1.424) - _month(0.712)) + 2 * _month(0.046 * 4)
                                            + _month(0.375 * 8) - _month(0.375 * 4), 2) == 2403.16
    assert finding.risk == "Low CPU — downsize to db.m7i.2xlarge (Multi-AZ: both instances)"


@pytest.mark.parametrize("engine,model,licence", [("sqlserver-ee", "license-included", 0.375),
                                                  ("sqlserver-se", "license-included", 0.12),
                                                  ("sqlserver-web", "license-included", 0.017),
                                                  ("sqlserver-se", "bring-your-own-media", 0.0),
                                                  ("sqlserver-dev-ee", "bring-your-own-license", 0.0)])
@pytest.mark.parametrize("klass", ["db.m7i.xlarge", "db.r8i.4xlarge", "db.m8a.2xlarge", "db.x2m.8xlarge"])
def test_multi_az_is_two_instances_with_windows_and_one_licence(engine, model, licence, klass):
    single = rds_monthly(klass, engine, model)
    vcpus = sqlserver_vcpus(klass)
    licence_monthly = _month(licence * max(vcpus, 4)) if licence else 0.0
    assert rds_monthly(klass, engine, model, multi_az=True) == round(2 * single - licence_monthly, 2)
    assert rds_standby_monthly(klass, engine, model) == round(single - licence_monthly, 2)
    assert rds_standby_monthly(klass, engine, model) == round(
        _month(_pricing.RDS_SQLSERVER_HOURLY[klass]) + _month(0.046 * vcpus), 2)


def test_multi_az_with_processor_features():
    """Optimize CPU: both instances' Windows fees for the instance's vCPUs (4 of its 8)."""
    four = [{"Name": "coreCount", "Value": "4"}, {"Name": "threadsPerCore", "Value": "1"}]
    [finding] = _rds("check_multi_az_non_prod", _db("sqlserver-ee", "db.m7i.4xlarge", MultiAZ=True,
                                                     LicenseModel="license-included", ProcessorFeatures=four))
    assert finding.monthly_savings == round(_month(1.424) + _month(0.046 * 4), 2)


def test_unknown_vcpus_multi_az_has_no_fee():
    bad = [{"Name": "coreCount", "Value": "x"}]
    assert rds_standby_monthly("db.m7i.4xlarge", "sqlserver-ee", "license-included", bad) == _month(1.424)


def test_no_engine_without_windows_changes():
    for engine, klass, model in (("mysql", "db.r5.large", None), ("sqlserver-ee", "db.m6i.xlarge", "license-included"),
                                 ("oracle-se2", "db.r5.large", "license-included")):
        assert rds_monthly(klass, engine, model, multi_az=True) == round(2 * rds_monthly(klass, engine, model), 2)


@pytest.mark.parametrize("check,extra", [("check_idle_instances", {}), ("check_oversized_instances", {}),
                                         ("check_unused_read_replicas", {"ReadReplicaSourceDBInstanceIdentifier": "p"}),
                                         ("check_multi_az_non_prod", {})])
def test_no_if_billed_note(check, extra):
    for klass in ("db.m7i.4xlarge", "db.m8a.4xlarge", "db.x2m.2xlarge"):
        [finding] = _rds(check, _db("sqlserver-se", klass, MultiAZ=True, LicenseModel="license-included", **extra))
        assert "Windows" not in finding.risk and "if billed" not in finding.risk


def test_no_standby_windows_helpers_left():
    assert not hasattr(_pricing, "standby_windows_note") and not hasattr(_pricing, "standby_windows_monthly")


# --------------------------------------------------------------------------
# 3. The release notes' SQL Server example
# --------------------------------------------------------------------------

def test_release_notes_example_is_an_offered_class():
    """SQL Server Enterprise offers db.m7i from xlarge (price list): the example is a
    licence-included Standard db.m7i.large (Windows for its 2 vCPUs, the licence for 4)."""
    notes = (pathlib.Path(__file__).resolve().parents[1] / "docs" / "RELEASE_NOTES.md").read_text(encoding="utf-8")
    section = notes.split("## Version 3.13.0", 1)[0]
    assert "Enterprise `db.m7i.large` $" not in section
    assert "$1,292.10" not in section
    assert _flat("licence-included Standard `db.m7i.large` $547.50") in _flat(section)
    assert _flat("licence-included Standard `db.m7i.large` $129.94, it is $547.50") in _flat(section)
    [finding] = _rds("check_idle_instances", _db("sqlserver-se", "db.m7i.large", LicenseModel="license-included"))
    assert finding.monthly_savings == round(_month(0.178) + _month(0.046 * 2 + 0.12 * 4), 2) == 547.5
    from kosty.providers.aws.services.rds.check_oversized_instances import _smallest_rds_size
    assert _smallest_rds_size("db.m7i.xlarge", "sqlserver-ee")   # Enterprise has no db.m7i.large


def _flat(text):
    return " ".join(text.split())


# --------------------------------------------------------------------------
# 4. sg-003: a group another group's rules reference is not orphaned
# --------------------------------------------------------------------------

def _pair(group_id):
    return {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
            "UserIdGroupPairs": [{"GroupId": group_id, "UserId": ACCOUNT_ID}]}


def _sg003(groups, attached=()):
    from kosty.providers.aws.services.sg import check_security_groups as mod
    aws = StubbedAWS()
    ec2 = aws.stub("ec2")
    ec2.add_response("describe_security_groups", {"SecurityGroups": groups}, {})
    ec2.add_response("describe_network_interfaces", {"NetworkInterfaces": [
        {"NetworkInterfaceId": "eni-1", "Groups": [{"GroupId": g, "GroupName": g} for g in attached]}]}, {})
    # no resource configuration names a group (lot 190 reads them when a group looks unused:
    # tests/test_regress_lot190_cost.py)
    with aws, collect_contained_errors("aws-sg-003", aws.region) as errors, \
            patch.object(mod, "_configured_groups", return_value=set()) as configured:
        findings = mod.check_unused_security_groups(session=aws.session, region=aws.region)
    assert errors.messages == []
    assert configured.called is bool(findings)
    return findings


def test_sg_003_group_referenced_by_another_group_is_not_reported():
    # app attached: the groups its rules reference are in use (lot 187: an unattached group's
    # references do not count, tests/test_regress_lot187_cost.py)
    groups = [
        {"GroupId": "sg-app", "GroupName": "app", "IpPermissions": [_pair("sg-db")], "IpPermissionsEgress": [_pair("sg-out")]},
        {"GroupId": "sg-db", "GroupName": "db"},              # referenced by app's ingress
        {"GroupId": "sg-out", "GroupName": "out"},            # referenced by app's egress
        {"GroupId": "sg-self", "GroupName": "self", "IpPermissions": [_pair("sg-self")]},   # only itself
        {"GroupId": "sg-lone", "GroupName": "lone"},
    ]
    findings = _sg003(groups, attached=["sg-app"])
    assert [f.resource_id for f in findings] == ["sg-lone", "sg-self"]


def test_sg_003_reference_from_an_attached_group_counts_too():
    groups = [{"GroupId": "sg-web", "GroupName": "web", "IpPermissions": [_pair("sg-admin")]},
              {"GroupId": "sg-admin", "GroupName": "admin"}]
    assert _sg003(groups, attached=["sg-web"]) == []


def test_sg_003_risk_names_what_is_not_read():
    [finding] = _sg003([{"GroupId": "sg-lone", "GroupName": "lone", "IpPermissions": [{"IpProtocol": "-1"}]}])
    assert finding.issue == "Security group not attached to any ENI"
    assert finding.risk == SG_003_RISK


SG_003_RISK = ("Not attached to any network interface, nor referenced by a group in use or named in the"
               " configuration of a Lambda function, ECS service, RDS, Aurora, DocumentDB, Neptune or Redshift"
               " database, EKS cluster or node group, SageMaker notebook instance or domain: likely unused,"
               " adds confusion during audits (launch templates, launch configurations, AWS Batch compute"
               " environments, EMR, Glue connections, CodeBuild projects, SageMaker user profiles, Redshift"
               " Serverless workgroups, DocumentDB elastic clusters and other services' configurations are"
               " not read: check them before deleting it)")   # lot 190


def test_sg_003_pair_without_group_id():
    groups = [{"GroupId": "sg-a", "GroupName": "a", "IpPermissions": [
        {"IpProtocol": "tcp", "UserIdGroupPairs": [{"UserId": ACCOUNT_ID}, {"GroupName": "web"}]}]}]
    assert [f.resource_id for f in _sg003(groups)] == ["sg-a"]


# --------------------------------------------------------------------------
# 5. The lot 182 upgrade note on the 26 db.m6g / db.r6g / db.r6i / db.t4g prices
# --------------------------------------------------------------------------

# 3.13.0's monthly prices of the 26 classes (rds_monthly of v3.13.0, MySQL)
PRICES_3130 = """
db.t4g.large 94.9 | db.t4g.xlarge 189.8 | db.t4g.2xlarge 379.6 | db.r6i.large 182.5 | db.r6i.xlarge 365.0
db.r6i.2xlarge 730.0 | db.r6i.4xlarge 1460.0 | db.r6i.8xlarge 2920.0 | db.r6i.12xlarge 4380.0
db.r6i.16xlarge 5840.0 | db.r6i.24xlarge 8760.0 | db.r6i.32xlarge 11680.0 | db.r6g.large 166.44
db.r6g.xlarge 332.88 | db.r6g.2xlarge 665.76 | db.r6g.4xlarge 1331.52 | db.r6g.8xlarge 2663.04
db.r6g.12xlarge 3994.56 | db.r6g.16xlarge 5326.08 | db.m6g.large 118.26 | db.m6g.xlarge 237.25
db.m6g.2xlarge 474.5 | db.m6g.4xlarge 949.0 | db.m6g.8xlarge 1898.0 | db.m6g.12xlarge 2847.0
db.m6g.16xlarge 3796.0
"""


def test_upgrade_note_range_on_the_right_price():
    """Audit 49 (docs): "0.6% to 6.5% too high" divided by 3.13.0's price; the other notes
    divide by the right one (Oracle BYOL 7.3% high, Db2 6.2% low): db.m6g.16xlarge $3,796.00
    against $3,550.72 is 6.9% too high."""
    rows = [entry.split() for line in PRICES_3130.strip().splitlines() for entry in line.split("|")]
    assert len(rows) == 26
    high = [(float(old) - rds_monthly(klass)) / rds_monthly(klass) * 100 for klass, old in rows]
    assert f"{min(high):.1f}% to {max(high):.1f}%" == "0.6% to 6.9%"
    notes = (pathlib.Path(__file__).resolve().parents[1] / "docs" / "RELEASE_NOTES.md").read_text(encoding="utf-8")
    assert _flat("3.13.0 had them 0.6% to 6.9% too high (`db.m6g.16xlarge` $3,796.00 a month, now $3,550.72;") \
        in _flat(notes.split("## Version 3.13.0", 1)[0])


# --------------------------------------------------------------------------
# Review of lot 185: the CPU guard is for skipped sizes only
# --------------------------------------------------------------------------

M4 = ["db.m4.large", "db.m4.xlarge", "db.m4.2xlarge", "db.m4.4xlarge", "db.m4.10xlarge", "db.m4.16xlarge"]


@pytest.mark.parametrize("path,kwargs", PATHS, ids=[p[0] for p in PATHS])
@pytest.mark.parametrize("engine,model", [("mysql", "general-public-license"), ("postgres", "postgresql-license"),
                                          ("oracle-ee", "bring-your-own-license"),
                                          ("sqlserver-ee", "license-included")])
def test_next_size_above_half_is_not_guarded(path, kwargs, engine, model):
    """db.m4 goes 4xlarge, 10xlarge, 16xlarge: db.m4.10xlarge to db.m4.4xlarge is the next size
    (2.5x smaller), not a skipped one: at 17% CPU it is reported as before lot 185 (the guard
    stopped it: 17% x 2.5 = 42.5%, over twice the threshold)."""
    kwargs = dict({"answers": {(engine, model): [(klass, True) for klass in M4]}}, **kwargs)
    [finding], _calls = _rds002(_dbs(engine, model, ["db.m4.10xlarge"]), cpu=17.0, **kwargs)
    assert finding.risk.startswith("Low CPU — downsize to db.m4.4xlarge")
    assert "offers" not in finding.risk and finding.monthly_savings > 0
