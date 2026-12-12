"""Regression tests of lot 181 (audit 48, cost).

1. SQL Server Developer Edition (`sqlserver-dev-ee`, created with the bring-your-own-license
   licence model: RDS User Guide, "Creating an RDS for SQL Server Developer Edition DB
   instance") was priced at the MySQL rate with no note: engine_price_note said nothing for
   every bring-your-own-license engine (it costs 1.1x to 1.75x that, 51 of its 97 classes unpriced).
   The SQL Server prices of the price list are used now: Developer Edition, SQL Server
   bring-your-own-media and, on the families whose licences are billed apart ("Unbundled
   Licensing"), licence-included SQL Server, each with the licence fees per vCPU of that
   offer (Windows for all, SQL Server for licence-included: review of lot 181); Oracle
   Standard Edition 2 licence-included too. Every engine still priced at the MySQL baseline
   says so (the engine x licence model matrix below);
2. rds-002's smallest sizes per engine lacked `sqlserver-dev-se` (its db.x2m starts at xlarge);
3. rds-002 said "price unknown for db.r6i.24xlarge" for an Oracle BYOL db.r6i.metal whose next
   smaller class is priced, the same as the metal one.

Prices: AWS Price List, AmazonRDS us-east-1 bulk file (2026-12-10), OnDemand, Single-AZ instance
rows ("InstanceUsage"); RDS Custom (Deployment Model "Custom") and Outposts rows left out.
Licence fees: AmazonRDSOCPULicenseFees us-east-1 bulk file (version 20261120224014).
"""
from unittest.mock import patch

import pytest

from kosty.providers.aws.services import _pricing
from kosty.providers.aws.services._pricing import (HOURS_PER_MONTH, engine_price_note, rds_monthly,
                                                   rds_standby_monthly, sqlserver_vcpus)
from tests.test_regress_lot178_cost import _db, _oversized, _rds

# SQL Server instance prices without the licence ("Unbundled Licensing" TRUE rows): the same
# price for every edition and licence model that offers the class. Class, $/hour, offered by
# E = Enterprise Developer, S = Standard Developer, M = Enterprise bring-your-own-media,
# N = Standard bring-your-own-media (licence-included Enterprise / Standard / Web on these
# families: the same instance prices); the licence fees per vCPU come on top (FEES)
SQLSERVER = """
db.m7i.large 0.178 SN | db.m7i.xlarge 0.356 ESMN | db.m7i.2xlarge 0.712 ESMN | db.m7i.4xlarge 1.424 ESMN
db.m7i.8xlarge 2.848 ESMN | db.m7i.12xlarge 4.272 ESMN | db.m7i.16xlarge 5.696 EM | db.m7i.24xlarge 8.544 EM
db.m7i.48xlarge 17.088 EM | db.m8a.large 0.2047 ESN | db.m8a.xlarge 0.4094 ESMN | db.m8a.2xlarge 0.819 ESMN
db.m8a.4xlarge 1.6379 ESMN | db.m8a.8xlarge 3.2757 ESMN | db.m8a.12xlarge 4.9136 ESMN
db.m8a.16xlarge 6.5514 EM | db.m8i.large 0.178 ESN | db.m8i.xlarge 0.356 ESMN | db.m8i.2xlarge 0.712 ESMN
db.m8i.4xlarge 1.424 ESMN | db.m8i.8xlarge 2.848 ESMN | db.m8i.12xlarge 4.272 ESMN | db.m8i.16xlarge 5.696 EM
db.m8i.24xlarge 8.544 EM | db.m8i.32xlarge 11.392 EM | db.m8i.48xlarge 17.088 EM | db.m8i.96xlarge 34.176 EM
db.m8id.large 0.2236 ESN | db.m8id.xlarge 0.4472 ESMN | db.m8id.2xlarge 0.8943 ESMN
db.m8id.4xlarge 1.7886 ESMN | db.m8id.8xlarge 3.5773 ESMN | db.m8id.12xlarge 5.3659 ESMN
db.m8id.16xlarge 7.1546 ESMN | db.m8id.24xlarge 10.7319 EM | db.m8id.32xlarge 14.3092 EM
db.m8id.48xlarge 21.4638 EM | db.m8id.96xlarge 42.9275 EM | db.r7i.large 0.25 SN | db.r7i.xlarge 0.5 ESMN
db.r7i.2xlarge 1.0 ESMN | db.r7i.4xlarge 2.0 ESMN | db.r7i.8xlarge 4.0 ESMN | db.r7i.12xlarge 6.0 ESMN
db.r7i.16xlarge 8.0 EM | db.r7i.24xlarge 12.0 EM | db.r7i.48xlarge 24.0 EM | db.r8a.large 0.2878 ESN
db.r8a.xlarge 0.5754 ESMN | db.r8a.2xlarge 1.1508 ESMN | db.r8a.4xlarge 2.3019 ESMN
db.r8a.8xlarge 4.6037 ESMN | db.r8a.12xlarge 6.9054 ESMN | db.r8a.16xlarge 9.2073 EM | db.r8i.large 0.25 ESN
db.r8i.xlarge 0.5 ESMN | db.r8i.2xlarge 1.0 ESMN | db.r8i.4xlarge 2.0 ESMN | db.r8i.8xlarge 4.0 ESMN
db.r8i.12xlarge 6.0 ESMN | db.r8i.16xlarge 8.0 EM | db.r8i.24xlarge 12.0 EM | db.r8i.32xlarge 16.0 EM
db.r8i.48xlarge 24.0 EM | db.r8i.96xlarge 48.0 EM | db.r8id.large 0.309 ESN | db.r8id.xlarge 0.618 ESMN
db.r8id.2xlarge 1.2361 ESMN | db.r8id.4xlarge 2.4722 ESMN | db.r8id.8xlarge 4.9444 ESMN
db.r8id.12xlarge 7.4165 ESMN | db.r8id.16xlarge 9.8887 ESMN | db.r8id.24xlarge 14.8331 EM
db.r8id.32xlarge 19.7774 EM | db.r8id.48xlarge 29.6662 EM | db.r8id.96xlarge 59.3323 EM
db.x2m.xlarge 1.902 ESMN | db.x2m.2xlarge 3.804 ESMN | db.x2m.4xlarge 7.608 ESMN | db.x2m.8xlarge 15.216 ESMN
db.x2m.16xlarge 30.432 EM | db.x2m.24xlarge 45.648 EM | db.x2m.32xlarge 60.864 EM
"""
# Enterprise Developer on the older families (licence not unbundled there; Developer Edition
# has no licence fee): class, $/hour
DEV_EE = """
db.m6i.xlarge 0.6 | db.m6i.2xlarge 1.2 | db.m6i.4xlarge 2.4 | db.m6i.8xlarge 4.8 | db.m6i.12xlarge 7.2
db.m6i.16xlarge 9.6 | db.m6i.24xlarge 14.4 | db.m6i.32xlarge 19.2 | db.r6i.xlarge 0.744 | db.r6i.2xlarge 1.488
db.r6i.4xlarge 2.976 | db.r6i.8xlarge 5.952 | db.r6i.12xlarge 8.928 | db.r6i.16xlarge 11.904
db.r6i.24xlarge 17.856 | db.r6i.32xlarge 23.808
"""
# Oracle Standard Edition 2, licence-included (the licence in the price): class, $/hour
ORACLE_SE2_LI = """
db.m3.medium 0.226 | db.m3.large 0.452 | db.m3.xlarge 0.903 | db.m3.2xlarge 1.806 | db.m4.large 0.442
db.m4.xlarge 0.885 | db.m4.2xlarge 1.768 | db.m4.4xlarge 3.537 | db.m5.large 0.438 | db.m5.xlarge 0.876
db.m5.2xlarge 1.752 | db.m5.4xlarge 3.504 | db.m8i.large 0.438 | db.m8i.xlarge 0.876 | db.m8i.2xlarge 1.752
db.m8i.4xlarge 3.504 | db.r3.large 0.489 | db.r3.xlarge 0.978 | db.r3.2xlarge 1.957 | db.r3.4xlarge 3.913
db.r4.large 0.4892 | db.r4.xlarge 0.9784 | db.r4.2xlarge 1.9568 | db.r4.4xlarge 3.9136 | db.r5.large 0.482
db.r5.xlarge 0.964 | db.r5.2xlarge 1.928 | db.r5.4xlarge 3.856 | db.r6i.large 0.482 | db.r6i.xlarge 0.964
db.r6i.2xlarge 1.928 | db.r6i.4xlarge 3.856 | db.r8i.large 0.482 | db.r8i.xlarge 0.964 | db.r8i.2xlarge 1.928
db.r8i.4xlarge 3.856 | db.t2.micro 0.038 | db.t2.small 0.075 | db.t2.medium 0.151 | db.t2.large 0.302
db.t2.xlarge 0.604 | db.t2.2xlarge 1.208 | db.t3.small 0.075 | db.t3.medium 0.15 | db.t3.large 0.3
db.t3.xlarge 0.6 | db.t3.2xlarge 1.2 | db.x2iedn.4xlarge 16.74
"""

# The price list's vCPU column for those classes: the vCPUs the licence fees are billed for
# (RDS User Guide, "DB instance classes that support Optimize CPU": from 2xlarge, half the EC2
# vCPUs). db.m8id.large and db.r8id.large say 4 here, 2 in the user guide (as every large).
VCPUS = """
db.m7i.large 2 | db.m7i.xlarge 4 | db.m7i.2xlarge 4 | db.m7i.4xlarge 8 | db.m7i.8xlarge 16
db.m7i.12xlarge 24 | db.m7i.16xlarge 32 | db.m7i.24xlarge 48 | db.m7i.48xlarge 96 | db.m8a.large 2
db.m8a.xlarge 4 | db.m8a.2xlarge 4 | db.m8a.4xlarge 8 | db.m8a.8xlarge 16 | db.m8a.12xlarge 24
db.m8a.16xlarge 32 | db.m8i.large 2 | db.m8i.xlarge 4 | db.m8i.2xlarge 4 | db.m8i.4xlarge 8
db.m8i.8xlarge 16 | db.m8i.12xlarge 24 | db.m8i.16xlarge 32 | db.m8i.24xlarge 48 | db.m8i.32xlarge 64
db.m8i.48xlarge 96 | db.m8i.96xlarge 192 | db.m8id.large 4 | db.m8id.xlarge 4 | db.m8id.2xlarge 4
db.m8id.4xlarge 8 | db.m8id.8xlarge 16 | db.m8id.12xlarge 24 | db.m8id.16xlarge 32 | db.m8id.24xlarge 48
db.m8id.32xlarge 64 | db.m8id.48xlarge 96 | db.m8id.96xlarge 192 | db.r7i.large 2 | db.r7i.xlarge 4
db.r7i.2xlarge 4 | db.r7i.4xlarge 8 | db.r7i.8xlarge 16 | db.r7i.12xlarge 24 | db.r7i.16xlarge 32
db.r7i.24xlarge 48 | db.r7i.48xlarge 96 | db.r8a.large 2 | db.r8a.xlarge 4 | db.r8a.2xlarge 4
db.r8a.4xlarge 8 | db.r8a.8xlarge 16 | db.r8a.12xlarge 24 | db.r8a.16xlarge 32 | db.r8i.large 2
db.r8i.xlarge 4 | db.r8i.2xlarge 4 | db.r8i.4xlarge 8 | db.r8i.8xlarge 16 | db.r8i.12xlarge 24
db.r8i.16xlarge 32 | db.r8i.24xlarge 48 | db.r8i.32xlarge 64 | db.r8i.48xlarge 96 | db.r8i.96xlarge 192
db.r8id.large 4 | db.r8id.xlarge 4 | db.r8id.2xlarge 4 | db.r8id.4xlarge 8 | db.r8id.8xlarge 16
db.r8id.12xlarge 24 | db.r8id.16xlarge 32 | db.r8id.24xlarge 48 | db.r8id.32xlarge 64 | db.r8id.48xlarge 96
db.r8id.96xlarge 192 | db.x2m.xlarge 4 | db.x2m.2xlarge 4 | db.x2m.4xlarge 8 | db.x2m.8xlarge 16
db.x2m.16xlarge 32 | db.x2m.24xlarge 48 | db.x2m.32xlarge 64
"""
# AmazonRDSOCPULicenseFees, us-east-1, $ per vCPU-hour: WindowsOSLicenseUsage for every edition
# (Enterprise, Standard, Web, Enterprise / Standard Developer, Enterprise / Standard BYOM),
# SQLServerLicenseUsage for licence-included Enterprise, Standard, Web
WINDOWS = 0.046
LICENCE = {"sqlserver-ee": 0.375, "sqlserver-se": 0.12, "sqlserver-web": 0.017}

FLAGS = {"E": ("sqlserver-dev-ee", "bring-your-own-license"), "S": ("sqlserver-dev-se", "bring-your-own-license"),
         "M": ("sqlserver-ee", "bring-your-own-media"), "N": ("sqlserver-se", "bring-your-own-media")}
UNKNOWN_VCPUS = " (licence fees per vCPU not included: vCPU count unknown)"
LI_BASELINE = " (MySQL baseline price: this engine's licence-included price is usually higher)"
DIFFERS = " (MySQL baseline price: this engine's price differs)"


def _rows(text):
    return [entry.split() for line in text.strip().splitlines() for entry in line.split("|")]


def _month(hourly):
    return round(float(hourly) * HOURS_PER_MONTH, 2)


def _vcpus(klass):
    """The billed vCPUs: the price list's, but 2 for db.m8id.large / db.r8id.large (user guide)."""
    return 2 if klass in ("db.m8id.large", "db.r8id.large") else int(dict(_rows(VCPUS))[klass])


def _expected(klass, hourly, engine, model=None, vcpus=None, multi_az=False):
    """Instance + Windows per vCPU + SQL Server licence per vCPU, 4 at least (licence-included);
    Multi-AZ: the instance and Windows twice, the SQL Server licence once (lot 185: the price
    list's WindowsLicenseMultiplier is 2 on the Multi-AZ rows)."""
    vcpus = _vcpus(klass) if vcpus is None else vcpus
    licence = LICENCE.get(engine, 0.0) * max(vcpus, 4) if model in (None, "license-included") else 0.0
    fees = round((WINDOWS * vcpus + licence) * HOURS_PER_MONTH, 2)
    single = round(_month(hourly) + fees, 2)
    return round(2 * single - _month(licence), 2) if multi_az else single


def test_the_price_list_is_read():
    rows = _rows(SQLSERVER)
    assert len(rows) == 83 and len(_rows(DEV_EE)) == 16 and len(_rows(ORACLE_SE2_LI)) == 48
    assert [sum(flag in r[2] for r in rows) for flag in "ESMN"] == [81, 54, 75, 54]
    assert [r[0] for r in _rows(VCPUS)] == [r[0] for r in rows]


@pytest.mark.parametrize("klass", [r[0] for r in _rows(VCPUS)])
def test_default_vcpus(klass):
    assert sqlserver_vcpus(klass) == _vcpus(klass)
    assert sqlserver_vcpus(klass, []) == _vcpus(klass)


# --------------------------------------------------------------------------
# 1. SQL Server Developer Edition, bring-your-own-media, licence-included; Oracle SE2 LI
# --------------------------------------------------------------------------

@pytest.mark.parametrize("klass,hourly,flags", _rows(SQLSERVER), ids=lambda v: v if v.startswith("db.") else "")
def test_every_sqlserver_instance_class_is_priced(klass, hourly, flags):
    """Bug: SQL Server Developer Edition and bring-your-own-media at the MySQL rate (no note for
    Developer Edition), db.m8i / db.m8id / db.r8i / db.r8id / db.x2m unpriced. Review: plus the
    Windows licence fee per vCPU (no SQL Server licence fee for them)."""
    for flag in flags:
        engine, model = FLAGS[flag]
        assert rds_monthly(klass, engine, model) == _expected(klass, hourly, engine, model), (engine, model)
        assert rds_monthly(klass, engine, model, multi_az=True) == _expected(klass, hourly, engine, model, multi_az=True)
        assert rds_standby_monthly(klass, engine, model) == round(_month(hourly) + _month(WINDOWS * _vcpus(klass)), 2)
        assert engine_price_note(engine, model, klass) == ""


@pytest.mark.parametrize("klass,hourly,flags", _rows(SQLSERVER), ids=lambda v: v if v.startswith("db.") else "")
@pytest.mark.parametrize("engine", ["sqlserver-ee", "sqlserver-se", "sqlserver-web"])
@pytest.mark.parametrize("model", ["license-included", None])
def test_licence_included_sqlserver_unbundled_families(klass, hourly, flags, engine, model):
    """On the families whose licences are billed apart, licence-included SQL Server pays the
    same instance price, plus Windows and its edition's SQL Server licence per vCPU (4 at
    least); Multi-AZ: the SQL Server licence for the active instance only."""
    assert rds_monthly(klass, engine, model) == _expected(klass, hourly, engine, model)
    assert rds_monthly(klass, engine, model, multi_az=True) == _expected(klass, hourly, engine, model, multi_az=True)
    assert engine_price_note(engine, model, klass) == ""


@pytest.mark.parametrize("klass,hourly", _rows(DEV_EE), ids=lambda v: v if v.startswith("db.") else "")
@pytest.mark.parametrize("model", ["bring-your-own-license", "bring-your-own-media", "license-included", None])
def test_every_developer_edition_class_is_priced(klass, hourly, model):
    assert rds_monthly(klass, "sqlserver-dev-ee", model) == _month(hourly)
    assert engine_price_note("sqlserver-dev-ee", model, klass) == ""


@pytest.mark.parametrize("model", ["bring-your-own-license", "bring-your-own-media", "license-included", None])
@pytest.mark.parametrize("engine", ["sqlserver-dev-ee", "sqlserver-dev-se"])
def test_developer_edition_whatever_its_licence_model(model, engine):
    """Developer Edition has no SQL Server licence fee: its price (and Windows's) whatever
    LicenseModel says, no note."""
    assert rds_monthly("db.r8i.xlarge", engine, model) == round(_month(0.5) + _month(0.046 * 4), 2)
    assert engine_price_note(engine, model, "db.r8i.xlarge") == ""


@pytest.mark.parametrize("klass,hourly", _rows(ORACLE_SE2_LI), ids=lambda v: v if v.startswith("db.") else "")
@pytest.mark.parametrize("engine", ["oracle-se2", "oracle-se2-cdb", "Oracle-SE2 "])
@pytest.mark.parametrize("model", ["license-included", None, " License-Included"])
def test_every_oracle_se2_licence_included_class_is_priced(klass, hourly, engine, model):
    """Bug: Oracle SE2 licence-included at the MySQL rate (2-3x low), 8 of its 48 classes
    unpriced (db.m8i, db.r8i)."""
    assert rds_monthly(klass, engine, model) == _month(hourly)
    assert engine_price_note(engine, model, klass) == ""


@pytest.mark.parametrize("klass,engine,model,monthly", [
    # Developer Edition: no Enterprise Developer price on a Standard Developer class it lacks
    ("db.m6i.xlarge", "sqlserver-dev-se", "bring-your-own-license", 0.0),
    # an unlisted size of a listed family: the family scales its own price (vCPUs unknown:
    # no licence fee, said by the note)
    ("db.m7i.32xlarge", "sqlserver-dev-ee", "bring-your-own-license", _month(0.356 * 32)),
    # bring-your-own-media is offered on the unbundled families only
    ("db.m6i.xlarge", "sqlserver-ee", "bring-your-own-media", 0.0),
    # Oracle SE2 licence-included has no db.m6i: "price unknown", not the MySQL price
    ("db.m6i.xlarge", "oracle-se2", "license-included", 0.0),
    # Oracle SE2 bring-your-own-license keeps its own (lot 178)
    ("db.m5.large", "oracle-se2", "bring-your-own-license", _month(0.171)),
    # Oracle Enterprise Edition has no licence-included offer: the MySQL baseline, noted;
    # the older Standard Edition (One) neither has Standard Edition 2's prices
    ("db.m5.large", "oracle-ee", "license-included", _month(0.171)),
    ("db.m5.large", "oracle-se", "license-included", _month(0.171)),
    ("db.m5.large", "oracle-se1", None, _month(0.171)),
    # SQL Server Express is not offered on the unbundled families: no instance price
    ("db.m7i.large", "sqlserver-ex", "license-included", _month(0.178)),
    ("db.m8i.large", "sqlserver-ex", "license-included", 0.0),
    # a licence model SQL Server does not offer: the MySQL baseline (noted), even on the
    # unbundled families
    ("db.r8a.xlarge", "sqlserver-ee", "bring-your-own-license", _month(0.6038)),
    # licence-included SQL Server on the older families (licence in the price, not in the
    # MySQL table): the MySQL baseline, noted
    ("db.m6i.xlarge", "sqlserver-ee", "license-included", _month(0.342)),
    ("db.r5.large", "sqlserver-se", None, _month(0.24)),
    ("db.t3.micro", "sqlserver-ex", "license-included", _month(0.017)),
    # RDS Custom for SQL Server: the MySQL baseline (not the RDS prices)
    ("db.r8a.xlarge", "custom-sqlserver-ee", "license-included", _month(0.6038)),
    ("db.r8a.xlarge", "custom-sqlserver-dev", "bring-your-own-media", _month(0.6038)),
])
def test_neighbours(klass, engine, model, monthly):
    assert rds_monthly(klass, engine, model) == pytest.approx(monthly, abs=0.011)


@pytest.mark.parametrize("engine,model,klass,note", [
    ("sqlserver-ee", "license-included", "db.m6i.xlarge", LI_BASELINE),
    ("sqlserver-ee", None, None, LI_BASELINE),
    ("sqlserver-web", "license-included", "db.m8a.large", ""),
    ("sqlserver-dev-ee", "bring-your-own-license", "db.m7i.32xlarge", UNKNOWN_VCPUS),
    ("sqlserver-ee", "license-included", "db.m7i.32xlarge", UNKNOWN_VCPUS),
    ("sqlserver-ee", "bring-your-own-media", "db.r8i.metal-48xl", UNKNOWN_VCPUS),
    ("sqlserver-ex", "license-included", "db.t3.micro", LI_BASELINE),
    ("oracle-ee", "license-included", "db.m5.large", LI_BASELINE),
    ("oracle-se2", "license-included", "db.m5.large", ""),
    ("oracle-se2", "license-included", None, ""),
    ("sqlserver-ee", "bring-your-own-media", "db.m6i.xlarge", ""),
    ("sqlserver-dev-se", "bring-your-own-license", "db.x2m.xlarge", ""),
    ("SQLSERVER-DEV-EE ", "Bring-Your-Own-License", "db.m6i.xlarge", ""),
    # an engine priced at the MySQL baseline always says so, whatever its licence model
    ("sqlserver-ee", "bring-your-own-license", "db.m6i.xlarge", DIFFERS),
    ("sqlserver-ee", "bring-your-own-license", "db.r8a.xlarge", DIFFERS),
    ("sqlserver-web", "general-public-license", "db.m8i.xlarge", DIFFERS),
    ("custom-sqlserver-ee", "bring-your-own-license", "db.m5.large", DIFFERS),
    ("custom-sqlserver-dev", "bring-your-own-media", "db.m5.large", DIFFERS),
    ("custom-sqlserver-se", "license-included", "db.m5.large", LI_BASELINE),
    ("custom-sqlserver-web", "license-included", "db.m7i.large", LI_BASELINE),
    ("oracle-se2", "general-public-license", "db.m5.large", DIFFERS),
    ("oracle-se", "license-included", "db.m5.large", LI_BASELINE),
    ("sqlserver-ex", "license-included", "db.m7i.large", LI_BASELINE),
    ("sqlserver-ex", "bring-your-own-media", "db.m7i.large", DIFFERS),
    # names and licence models as written
    (" Aurora-MySQL", None, "db.r5.large", " (MySQL baseline price: the Aurora price is higher, I/O-Optimized more)"),
    ("SQLServer-EE ", " License-Included ", "db.r8a.large", ""),
    ("SQLServer-SE ", " Bring-Your-Own-Media", "db.r8a.large", ""),
    (" DB2-AE", " Bring-Your-Own-License", "db.r6i.large", ""),
    ("Custom-Oracle-EE ", "bring-your-own-license", "db.r5.large",
     " (MySQL baseline price: the RDS Custom for Oracle price differs)"),
    ("mysql", "general-public-license", "db.m5.large", ""), ("mariadb", None, "db.m5.large", ""),
    ("postgres", "postgresql-license", "db.m5.large", ""), ("", None, "db.m5.large", ""),
])
def test_engine_price_notes(engine, model, klass, note):
    assert engine_price_note(engine, model, klass) == note


# RDS engine names (botocore's CreateDBInstance and PurchaseReservedDBInstancesOffering
# documentation; aurora, oracle-se and oracle-se1 older ones) and licence models
ENGINES = ["aurora", "aurora-mysql", "aurora-postgresql", "custom-oracle-ee", "custom-oracle-ee-cdb",
           "custom-oracle-se2", "custom-oracle-se2-cdb", "custom-sqlserver-ee", "custom-sqlserver-se",
           "custom-sqlserver-web", "custom-sqlserver-dev", "db2-ae", "db2-ce", "db2-se", "mariadb", "mysql",
           "oracle-ee", "oracle-ee-cdb", "oracle-se2", "oracle-se2-cdb", "oracle-se", "oracle-se1", "postgres",
           "sqlserver-dev-ee", "sqlserver-dev-se", "sqlserver-ee", "sqlserver-se", "sqlserver-ex", "sqlserver-web"]
MODELS = ["license-included", "bring-your-own-license", "bring-your-own-media", "general-public-license",
          "postgresql-license", "marketplace-license", "", None]
CLASSES = ["db.m6i.xlarge", "db.r8a.xlarge", "db.m7i.2xlarge", "db.t3.medium", "db.r5.large", "db.x2g.large"]


@pytest.mark.parametrize("engine", ENGINES)
@pytest.mark.parametrize("model", MODELS)
def test_every_engine_priced_at_the_mysql_baseline_says_so(engine, model):
    """Audit of the engine x licence model matrix: a price taken from the MySQL table for an
    engine other than MySQL / MariaDB carries a "MySQL baseline" note; an engine's own price
    does not."""
    for klass in CLASSES:
        with patch.dict(_pricing.RDS_HOURLY, {klass: 1000.0}):
            baseline = rds_monthly(klass, engine, model) == 1000.0 * HOURS_PER_MONTH
        note = engine_price_note(engine, model, klass)
        if baseline and engine not in ("mysql", "mariadb"):
            assert note.startswith(" (MySQL baseline price"), (klass, note)
        else:
            assert "MySQL baseline" not in note, (klass, note)


def test_rds_001_developer_edition_repro():
    """The audit's repro: an idle SQL Server Developer Edition db.m6i.xlarge was $249.66/mo
    (MySQL), no note; it costs $0.60/hour."""
    [finding] = _rds("check_idle_instances", _db("sqlserver-dev-ee", "db.m6i.xlarge",
                                                  LicenseModel="bring-your-own-license"))
    assert finding.monthly_savings == 438.0
    assert finding.risk == "Idle database: its whole cost is the saving"


def test_rds_002_developer_edition_repro():
    [finding] = _rds("check_oversized_instances", _db("sqlserver-dev-ee", "db.m6i.2xlarge",
                                                       LicenseModel="bring-your-own-license"))
    assert finding.monthly_savings == 438.0
    assert finding.risk == "Low CPU — downsize to db.m6i.xlarge"


# the Windows licence fee of a 4-vCPU instance (billed on a Multi-AZ standby too: lot 185)
WINDOWS_4 = _month(0.046 * 4)


def test_rds_003_licence_included_unbundled_class():
    """Multi-AZ: the instance and its Windows fee twice, the SQL Server licence once (the
    active instance's; lot 185)."""
    [finding] = _rds("check_unused_read_replicas", _db("sqlserver-ee", "db.r8i.2xlarge", MultiAZ=True,
                                                        LicenseModel="license-included",
                                                        ReadReplicaSourceDBInstanceIdentifier="prod-db"))
    assert finding.monthly_savings == round(2 * 730.0 + 1229.32 + WINDOWS_4, 2) == 2823.64
    assert finding.risk == ("A replica nobody reads from: its whole instance cost is the saving (Multi-AZ: both"
                            " instances)")


def test_rds_004_oracle_se2_licence_included():
    [finding] = _rds("check_multi_az_non_prod", _db("oracle-se2", "db.r5.xlarge", MultiAZ=True,
                                                     LicenseModel="license-included"))
    assert finding.monthly_savings == _month(0.964)
    assert finding.risk == "The standby doubles the instance cost for dev/test HA: Single-AZ saves one instance"


def test_rds_004_sqlserver_byom():
    """The standby: its instance and its Windows fee (4 vCPUs; lot 185)."""
    [finding] = _rds("check_multi_az_non_prod", _db("sqlserver-se", "db.m8i.xlarge", MultiAZ=True,
                                                     LicenseModel="bring-your-own-media"))
    assert finding.monthly_savings == round(_month(0.356) + WINDOWS_4, 2) == 394.2
    assert finding.risk == "The standby doubles the instance cost for dev/test HA: Single-AZ saves one instance"


def test_rds_001_licence_included_unbundled_class():
    [finding] = _rds("check_idle_instances", _db("sqlserver-web", "db.r8i.xlarge", LicenseModel="license-included"))
    assert finding.monthly_savings == round(365.0 + _month(0.046 * 4 + 0.017 * 4), 2) == 548.96
    assert finding.risk == "Idle database: its whole cost is the saving"


def test_rds_002_licence_included_unbundled_class():
    """db.m8i.2xlarge and db.m8i.xlarge both have 4 vCPUs: the same licence fees."""
    [finding] = _rds("check_oversized_instances", _db("sqlserver-ee", "db.m8i.2xlarge", LicenseModel="license-included"))
    assert finding.monthly_savings == round(_month(0.712) - _month(0.356), 2)
    assert finding.risk == "Low CPU — downsize to db.m8i.xlarge"


def test_rds_004_licence_included_unbundled_class():
    """The standby pays no SQL Server licence: removing it saves its instance and its Windows
    fee (lot 185)."""
    [finding] = _rds("check_multi_az_non_prod", _db("sqlserver-se", "db.x2m.xlarge", MultiAZ=True,
                                                     LicenseModel="license-included"))
    assert finding.monthly_savings == round(_month(1.902) + WINDOWS_4, 2) == 1522.78
    assert finding.risk == "The standby doubles the instance cost for dev/test HA: Single-AZ saves one instance"


def test_review_2_example_rds_004():
    """Review 2: a licence-included Enterprise db.m7i.xlarge's standby: $259.88, and its
    Windows fee $134.32 (lot 185)."""
    [finding] = _rds("check_multi_az_non_prod", _db("sqlserver-ee", "db.m7i.xlarge", MultiAZ=True,
                                                     LicenseModel="license-included"))
    assert finding.monthly_savings == 394.2 and "Windows" not in finding.risk


def test_rds_001_multi_az_with_the_standby_windows_fee():
    [finding] = _rds("check_idle_instances", _db("sqlserver-ee", "db.m7i.xlarge", MultiAZ=True,
                                                  LicenseModel="license-included"))
    assert finding.monthly_savings == round(2 * _month(0.356) + _month(0.046 * 4 + 0.375 * 4) + WINDOWS_4, 2) \
        == 1883.4
    assert finding.risk == "Idle database: its whole cost is the saving (Multi-AZ: both instances)"


def test_no_windows_note_without_a_windows_fee():
    for engine, klass in (("mysql", "db.r5.large"), ("sqlserver-ee", "db.m6i.xlarge"), ("oracle-se2", "db.r5.large")):
        [finding] = _rds("check_multi_az_non_prod", _db(engine, klass, MultiAZ=True, LicenseModel="license-included"))
        assert "Windows" not in finding.risk


# Review of lot 181: the licence fees per vCPU (AmazonRDSOCPULicenseFees)

def test_review_examples():
    """The review's examples: a Developer Edition db.r7i.xlarge (4 vCPUs) showed $365.00/mo,
    it costs $499.32 (Windows $0.046 per vCPU-hour); a licence-included Enterprise
    db.m7i.large $129.94, it costs $1,292.10 (Windows for 2 vCPUs, SQL Server for 4)."""
    [finding] = _rds("check_idle_instances", _db("sqlserver-dev-ee", "db.r7i.xlarge",
                                                  LicenseModel="bring-your-own-license"))
    assert finding.monthly_savings == 499.32 and finding.risk == "Idle database: its whole cost is the saving"
    [finding] = _rds("check_idle_instances", _db("sqlserver-ee", "db.m7i.large", LicenseModel="license-included"))
    assert finding.monthly_savings == 1292.1 and finding.risk == "Idle database: its whole cost is the saving"


@pytest.mark.parametrize("engine,model,monthly", [
    # db.m7i.large, 2 vCPUs: Windows for 2, the SQL Server licence for 4 (Microsoft's minimum)
    ("sqlserver-ee", "license-included", round(_month(0.178) + _month(0.046 * 2 + 0.375 * 4), 2)),
    ("sqlserver-se", "license-included", round(_month(0.178) + _month(0.046 * 2 + 0.12 * 4), 2)),
    ("sqlserver-web", "license-included", round(_month(0.178) + _month(0.046 * 2 + 0.017 * 4), 2)),
    ("sqlserver-se", "bring-your-own-media", round(_month(0.178) + _month(0.046 * 2), 2)),
    ("sqlserver-dev-se", "bring-your-own-license", round(_month(0.178) + _month(0.046 * 2), 2)),
])
def test_each_edition_and_the_4_vcpu_minimum(engine, model, monthly):
    assert rds_monthly("db.m7i.large", engine, model) == monthly


PF = [{"Name": "coreCount", "Value": "4"}, {"Name": "threadsPerCore", "Value": "1"}]


@pytest.mark.parametrize("klass,features,vcpus", [
    ("db.m7i.4xlarge", None, 8), ("db.m7i.4xlarge", PF, 4),
    ("db.m7i.4xlarge", [{"Name": "coreCount", "Value": "2"}], 2),
    ("db.m7i.xlarge", [{"Name": "coreCount", "Value": "1"}], 2),            # 2 threads per core
    ("db.m7i.xlarge", [{"Name": "threadsPerCore", "Value": "1"}], 2),       # its 2 cores
    ("db.m8a.2xlarge", [{"Name": "coreCount", "Value": "8"}], 8),           # AMD: every core enabled
    ("db.m8a.xlarge", [{"Name": "threadsPerCore", "Value": "1"}], 4),       # AMD: 4 cores, 1 thread
    ("db.x2m.xlarge", [{"Name": "coreCount", "Value": "1"}], 2),
    ("db.m7i.4xlarge", [{"Name": "coreCount", "Value": "x"}], None),
    ("db.m7i.4xlarge", [{"Name": "coreCount", "Value": "0"}], None),
    ("db.m7i.4xlarge", [{"Name": "threadsPerCore", "Value": None}], None),
    ("db.m7i.4xlarge", [{"Name": "other", "Value": "3"}, "junk"], 8),
    ("db.m7i.32xlarge", None, None), ("db.m6i.xlarge", None, None), ("", None, None),
])
def test_processor_features(klass, features, vcpus):
    """Optimize CPU: DescribeDBInstances ProcessorFeatures, coreCount x threadsPerCore."""
    assert sqlserver_vcpus(klass, features) == vcpus


def test_processor_features_change_the_licence_fees():
    full = round(_month(1.424) + _month(0.046 * 8 + 0.375 * 8), 2)
    assert rds_monthly("db.m7i.4xlarge", "sqlserver-ee", "license-included") == full
    assert rds_monthly("db.m7i.4xlarge", "sqlserver-ee", "license-included", PF) == round(
        _month(1.424) + _month(0.046 * 4 + 0.375 * 4), 2)
    # 2 vCPUs: Windows for 2, SQL Server for 4
    assert rds_monthly("db.m7i.4xlarge", "sqlserver-ee", "license-included", [{"Name": "coreCount", "Value": "2"}]) \
        == round(_month(1.424) + _month(0.046 * 2 + 0.375 * 4), 2)
    # unreadable: the instance price, and the note
    bad = [{"Name": "coreCount", "Value": "x"}]
    assert rds_monthly("db.m7i.4xlarge", "sqlserver-ee", "license-included", bad) == _month(1.424)
    assert engine_price_note("sqlserver-ee", "license-included", "db.m7i.4xlarge", bad) == UNKNOWN_VCPUS
    # no fee anywhere else (Oracle has processor features too)
    assert rds_monthly("db.r5.large", "oracle-ee", "bring-your-own-license", PF) == _month(0.233)


def test_standby():
    assert rds_standby_monthly("db.m7i.4xlarge", "sqlserver-ee", "license-included") == round(
        _month(1.424) + _month(0.046 * 8), 2)
    assert rds_standby_monthly("db.r5.large", "mysql") == _month(0.24)
    assert rds_standby_monthly("db.zz9.large", "mysql") == 0.0


def test_rds_001_processor_features():
    [finding] = _rds("check_idle_instances", _db("sqlserver-ee", "db.m7i.4xlarge", LicenseModel="license-included",
                                                  ProcessorFeatures=PF))
    assert finding.monthly_savings == round(_month(1.424) + _month(0.046 * 4 + 0.375 * 4), 2)


def test_rds_001_unknown_vcpus_says_so():
    [finding] = _rds("check_idle_instances", _db("sqlserver-ee", "db.m7i.4xlarge", LicenseModel="license-included",
                                                  ProcessorFeatures=[{"Name": "coreCount", "Value": "x"}]))
    assert finding.monthly_savings == _month(1.424)
    assert finding.risk == "Idle database: its whole cost is the saving" + UNKNOWN_VCPUS


def test_rds_002_multi_az_counts_the_licence_once():
    """db.m7i.4xlarge (8 vCPUs) to db.m7i.2xlarge (4): both instances' prices and Windows fees
    (lot 185), the SQL Server licence of the active one."""
    [finding] = _rds("check_oversized_instances", _db("sqlserver-ee", "db.m7i.4xlarge", MultiAZ=True,
                                                       LicenseModel="license-included"))
    assert finding.monthly_savings == round(2 * (_month(1.424) - _month(0.712))
                                            + _month(0.046 * 8 + 0.375 * 8) - _month(0.046 * 4 + 0.375 * 4)
                                            + WINDOWS_4, 2) == 2403.16
    assert finding.risk == "Low CPU — downsize to db.m7i.2xlarge (Multi-AZ: both instances)"


def test_rds_002_processor_features_of_the_instance_only():
    """The instance's own vCPUs (4 of its 8 cores); the smaller class with its defaults (4)."""
    [finding] = _rds("check_oversized_instances", _db("sqlserver-ee", "db.m7i.4xlarge", LicenseModel="license-included",
                                                       ProcessorFeatures=PF))
    assert finding.monthly_savings == round(_month(1.424) - _month(0.712), 2)


def test_rds_002_single_az_has_no_standby_note():
    [finding] = _rds("check_oversized_instances", _db("sqlserver-ee", "db.m7i.4xlarge", LicenseModel="license-included"))
    assert finding.risk == "Low CPU — downsize to db.m7i.2xlarge"


def test_rds_002_multi_az_amd_with_every_core():
    """An AMD db.m8a.4xlarge with its 16 cores (Optimize CPU) moves to a db.m8a.2xlarge with 8,
    its most: both Windows fees 8 vCPUs lower (lot 185)."""
    sixteen = [{"Name": "coreCount", "Value": "16"}, {"Name": "threadsPerCore", "Value": "1"}]
    [finding] = _rds("check_oversized_instances", _db("sqlserver-se", "db.m8a.4xlarge", MultiAZ=True,
                                                       LicenseModel="license-included", ProcessorFeatures=sixteen))
    assert finding.risk == "Low CPU — downsize to db.m8a.2xlarge (Multi-AZ: both instances)"
    assert finding.monthly_savings == round(2 * (_month(1.6379) - _month(0.819))
                                            + _month((0.046 + 0.12) * 16) - _month((0.046 + 0.12) * 8)
                                            + _month(0.046 * 8), 2)


@pytest.mark.parametrize("check,extra", [("check_idle_instances", {}),
                                         ("check_unused_read_replicas", {"ReadReplicaSourceDBInstanceIdentifier": "p"}),
                                         ("check_multi_az_non_prod", {})])
def test_standby_note_with_processor_features(check, extra):
    """The standby's Windows fee for the instance's vCPUs (4 of its 8 here), counted (lot 185:
    no note)."""
    [finding] = _rds(check, _db("sqlserver-ee", "db.m7i.4xlarge", MultiAZ=True, LicenseModel="license-included",
                                ProcessorFeatures=PF, **extra))
    assert "Windows" not in finding.risk
    single = round(_month(1.424) + _month(0.046 * 4 + 0.375 * 4), 2)
    assert finding.monthly_savings == (round(_month(1.424) + WINDOWS_4, 2) if check == "check_multi_az_non_prod"
                                       else round(2 * single - _month(0.375 * 4), 2))


def test_rds_002_smaller_class_keeps_the_instance_vcpus():
    """Review 2: a db.m7i.8xlarge limited to 6 vCPUs moving to a db.m7i.4xlarge keeps 6 (it
    allows 8): the same licence fees, the instance's difference is saved."""
    six = [{"Name": "coreCount", "Value": "6"}, {"Name": "threadsPerCore", "Value": "1"}]
    [finding] = _rds("check_oversized_instances", _db("sqlserver-ee", "db.m7i.8xlarge", LicenseModel="license-included",
                                                       ProcessorFeatures=six))
    assert finding.monthly_savings == round(_month(2.848) - _month(1.424), 2) == 1039.52


def test_rds_002_review_2_repro():
    """Review 2: licence-included Enterprise db.m7i.48xlarge at 4 vCPUs (coreCount 4): -$7,285.40
    "downsize to db.m7i.24xlarge", the 24xlarge priced with its 48 default vCPUs."""
    four = [{"Name": "coreCount", "Value": "4"}, {"Name": "threadsPerCore", "Value": "1"}]
    [finding] = _rds("check_oversized_instances", _db("sqlserver-ee", "db.m7i.48xlarge", LicenseModel="license-included",
                                                       ProcessorFeatures=four))
    assert finding.monthly_savings == round(_month(17.088) - _month(8.544), 2) == 6237.12
    assert finding.risk == "Low CPU — downsize to db.m7i.24xlarge"


@pytest.mark.parametrize("klass,target,features,expected", [
    ("db.m8a.4xlarge", "db.m8a.2xlarge", [{"Name": "coreCount", "Value": "16"}], "8"),   # AMD: up to 8
    ("db.m8a.4xlarge", "db.m8a.2xlarge", [{"Name": "coreCount", "Value": "2"}], "2"),
    ("db.m7i.4xlarge", "db.m7i.2xlarge", PF, "4"),
    ("db.m7i.2xlarge", "db.m7i.xlarge", [{"Name": "coreCount", "Value": "4"}], "2x2"),   # 2 cores x 2 threads
    ("db.m7i.2xlarge", "db.m7i.xlarge", [{"Name": "coreCount", "Value": "3"}], "2x2"),   # 3 vCPUs: up to 4
    ("db.m7i.xlarge", "db.m7i.large", [{"Name": "coreCount", "Value": "1"}], "1x2"),
    ("db.m8a.xlarge", "db.m8a.large", [{"Name": "coreCount", "Value": "4"}], "2"),
    # review 3: rounded up to a core count the smaller class offers
    ("db.m8a.16xlarge", "db.m8a.12xlarge", [{"Name": "coreCount", "Value": "10"}], "12"),
    ("db.m8a.16xlarge", "db.m8a.12xlarge", [{"Name": "coreCount", "Value": "6"}], "6"),
    ("db.r8a.12xlarge", "db.r8a.8xlarge", [{"Name": "coreCount", "Value": "5"}], "8"),
    ("db.r8a.8xlarge", "db.r8a.4xlarge", [{"Name": "coreCount", "Value": "3"}], "4"),
    ("db.r8a.8xlarge", "db.r8a.4xlarge", [{"Name": "coreCount", "Value": "13"}], "14"),
    ("db.m8a.16xlarge", "db.m8a.12xlarge", [{"Name": "coreCount", "Value": "56"}], "48"),
    ("db.m8i.48xlarge", "db.m8i.32xlarge", [{"Name": "coreCount", "Value": "7"}], "8"),
    ("db.m8i.96xlarge", "db.m8i.48xlarge", [{"Name": "coreCount", "Value": "13"}], "15"),
    ("db.r8id.32xlarge", "db.r8id.24xlarge", [{"Name": "coreCount", "Value": "1"}], "4"),
    ("db.m7i.4xlarge", "db.m7i.2xlarge", None, None), ("db.m7i.4xlarge", "db.m7i.2xlarge", [], None),
    # the instance's vCPUs unknown: the target's too (no fee on either side)
    ("db.m7i.4xlarge", "db.m7i.2xlarge", [{"Name": "coreCount", "Value": "x"}], "unknown"),
    ("db.m7i.64xlarge", "db.m7i.48xlarge", PF, "unknown"), ("db.m7i.64xlarge", "db.m7i.48xlarge", None, "unknown"),
    ("db.m6i.4xlarge", "db.m6i.2xlarge", None, None), ("db.r5.4xlarge", "db.r5.2xlarge", None, None),
    ("db.m7i.4xlarge", "db.m7i.3xlarge", PF, None), ("db.m7i.4xlarge", None, PF, None),
])
def test_downsized_processor_features(klass, target, features, expected):
    result = _pricing.downsized_processor_features(klass, target, features)
    cores, _, threads = expected.partition("x") if expected else ("", "", "")
    assert result == (None if expected is None else [{"Name": "coreCount", "Value": "unknown"}] if expected == "unknown"
                      else [{"Name": "coreCount", "Value": cores}, {"Name": "threadsPerCore", "Value": threads or "1"}])


# RDS User Guide, "DB instance classes that support Optimize CPU": threads per core and the
# valid CPU cores of each class ("a-b" every count, "a-b/n" steps of n)
OPTIMIZE_CPU = """
m7i r7i m8i r8i m8id r8id x2m: xlarge 2 1-2 | 2xlarge 1 1-4 | 4xlarge 1 1-8 | 8xlarge 1 1-16 | 16xlarge 1 1-32
m7i r7i m8i r8i m8id r8id: large 2 1-1 | 12xlarge 1 1-24
m7i r7i x2m: 24xlarge 1 1-48
m7i r7i: 48xlarge 1 4-96/2
m8i r8i m8id r8id: 24xlarge 1 4-48/2 | 32xlarge 1 4-64/2 | 48xlarge 1 6-96/3 | 96xlarge 1 12-192/6
x2m: 32xlarge 1 1-64
m8a r8a: large 1 1-2 | xlarge 1 1-4 | 2xlarge 1 1-8 | 4xlarge 1 1-2,4-16/2 | 8xlarge 1 1-4,8-32/4
m8a r8a: 12xlarge 1 1-6,12-48/6 | 16xlarge 1 1-8,16-64/8
"""


def _optimize_cpu():
    table = {}
    for line in OPTIMIZE_CPU.strip().splitlines():
        families, _, entries = line.partition(":")
        for entry in entries.split("|"):
            size, threads, spec = entry.split()
            cores = []
            for part in spec.split(","):
                span, _, step = part.partition("/")
                low, high = map(int, span.split("-"))
                cores += list(range(low, high + 1, int(step or 1)))
            for family in families.split():
                table[f"db.{family}.{size}"] = (int(threads), cores)
    return table


def test_optimize_cpu_table_covers_every_class():
    assert set(_optimize_cpu()) == {r[0] for r in _rows(SQLSERVER)}


@pytest.mark.parametrize("klass", [r[0] for r in _rows(SQLSERVER)])
def test_valid_core_counts(klass):
    threads, cores = _optimize_cpu()[klass]
    assert _pricing._sqlserver_core_counts(klass) == (threads, cores)
    assert max(cores) * threads == _pricing.sqlserver_max_vcpus(klass)


def test_rds_002_rounded_up_core_count_dearer():
    """A licence-included Enterprise db.m8a.16xlarge at 7 cores: the db.m8a.12xlarge offers 6
    or 12, 12 keeps its vCPUs, and costs more (5 vCPUs of fees): no saving, said. Multi-AZ (the
    instance twice, the fees once) still saves."""
    seven = [{"Name": "coreCount", "Value": "7"}, {"Name": "threadsPerCore", "Value": "1"}]
    [finding] = _rds("check_oversized_instances", _db("sqlserver-ee", "db.m8a.16xlarge", LicenseModel="license-included",
                                                       ProcessorFeatures=seven))
    assert finding.monthly_savings == 0
    assert finding.risk == ("Low CPU — downsize to db.m8a.12xlarge (db.m8a.12xlarge costs more than db.m8a.16xlarge:"
                            " no saving)")
    [finding] = _rds("check_oversized_instances", _db("sqlserver-ee", "db.m8a.16xlarge", MultiAZ=True,
                                                       LicenseModel="license-included", ProcessorFeatures=seven))
    assert finding.monthly_savings == round(2 * (_month(6.5514) - _month(4.9136))
                                            + _month(0.421 * 7) - _month(0.421 * 12)
                                            + _month(0.046 * 7) - _month(0.046 * 12), 2) == 686.63
    assert finding.risk == "Low CPU — downsize to db.m8a.12xlarge (Multi-AZ: both instances)"


def test_rds_002_amd_odd_core_count():
    """Review 3: a db.m8a.16xlarge at 10 cores moves to a db.m8a.12xlarge, which offers 6 or 12:
    priced with 12 (2 vCPUs of fees more), the saving not overstated."""
    ten = [{"Name": "coreCount", "Value": "10"}, {"Name": "threadsPerCore", "Value": "1"}]
    [finding] = _rds("check_oversized_instances", _db("sqlserver-se", "db.m8a.16xlarge", LicenseModel="license-included",
                                                       ProcessorFeatures=ten))
    assert finding.monthly_savings == round(round(_month(6.5514) + _month((0.046 + 0.12) * 10), 2)
                                            - round(_month(4.9136) + _month((0.046 + 0.12) * 12), 2), 2)


def test_rds_002_unknown_vcpus_on_both_sides():
    """Unreadable processor features: the instance and the smaller class both priced without
    the fees (the saving is the instance difference), and the note."""
    [finding] = _rds("check_oversized_instances", _db("sqlserver-ee", "db.m7i.4xlarge", LicenseModel="license-included",
                                                       ProcessorFeatures=[{"Name": "coreCount", "Value": "x"}]))
    assert finding.monthly_savings == round(_month(1.424) - _month(0.712), 2)
    assert finding.risk == "Low CPU — downsize to db.m7i.2xlarge" + UNKNOWN_VCPUS


@pytest.mark.parametrize("klass,most", [("db.m8a.2xlarge", 8), ("db.r8a.16xlarge", 64), ("db.m8a.xlarge", 4),
                                        ("db.m8a.large", 2), ("db.m7i.2xlarge", 4), ("db.x2m.32xlarge", 64),
                                        ("db.m7i.metal", None)])
def test_max_vcpus(klass, most):
    assert _pricing.sqlserver_max_vcpus(klass) == most


GUARD_CLASSES = [r[0] for r in _rows(SQLSERVER) if r[0].split(".")[1] in ("m7i", "m8a", "r8id", "x2m")]


@pytest.mark.parametrize("engine,model", [("sqlserver-ee", "license-included"), ("sqlserver-se", "license-included"),
                                          ("sqlserver-web", None), ("sqlserver-dev-ee", "bring-your-own-license"),
                                          ("sqlserver-se", "bring-your-own-media")])
def test_no_negative_saving_on_any_rds_check(engine, model):
    """Review 2: no RDS check reports a negative saving, whatever the processor features
    (202 rds-002 cases were negative with coreCount 1 / 2 / 4)."""
    checks = ("check_idle_instances", "check_oversized_instances", "check_multi_az_non_prod",
              "check_unused_read_replicas")
    for klass in GUARD_CLASSES:
        units = _pricing._size_units(klass.rpartition(".")[2])
        for cores in (None, 1, 2, 4, 2 * units):
            features = None if cores is None else [{"Name": "coreCount", "Value": str(cores)},
                                                   {"Name": "threadsPerCore", "Value": "1"}]
            for multi_az in (False, True):
                for check in checks:
                    extra = {"ReadReplicaSourceDBInstanceIdentifier": "p"} if check == "check_unused_read_replicas" else {}
                    for finding in _rds(check, _db(engine, klass, LicenseModel=model, ProcessorFeatures=features,
                                                   MultiAZ=multi_az or check == "check_multi_az_non_prod", **extra)):
                        assert finding.monthly_savings >= 0, (klass, cores, multi_az, check, finding.monthly_savings)


def test_rds_002_a_dearer_smaller_class_saves_nothing():
    """The guard: a smaller class dearer than the instance (no price list case left) is $0,
    "costs more"."""
    from kosty.providers.aws.services.rds import check_oversized_instances as mod
    prices = {"db.r5.4xlarge": 100.0, "db.r5.2xlarge": 150.0}
    with patch.object(mod, "rds_monthly", side_effect=lambda klass, *a, **k: prices.get(klass, 0.0)):
        # (lot 185: the orderable answer lists every class the engine offers)
        offered = ["db.r5.large", "db.r5.2xlarge", "db.r5.4xlarge"]
        [finding] = _oversized(_db("mysql", "db.r5.4xlarge"), orderable=offered)
        [maz] = _oversized(_db("mysql", "db.r5.4xlarge", MultiAZ=True), orderable=offered)
    assert finding.monthly_savings == maz.monthly_savings == 0
    assert finding.risk == "Low CPU — downsize to db.r5.2xlarge (db.r5.2xlarge costs more than db.r5.4xlarge: no saving)"


BAD = [{"Name": "coreCount", "Value": "x"}]


@pytest.mark.parametrize("check,extra", [("check_idle_instances", {}), ("check_oversized_instances", {}),
                                         ("check_multi_az_non_prod", {"MultiAZ": True}),
                                         ("check_unused_read_replicas", {"ReadReplicaSourceDBInstanceIdentifier": "p"})])
def test_every_check_reads_the_processor_features(check, extra):
    """Unreadable processor features: the note, on every check (and the fees of known ones)."""
    [finding] = _rds(check, _db("sqlserver-ee", "db.m7i.4xlarge", LicenseModel="license-included",
                                ProcessorFeatures=BAD, **extra))
    assert finding.risk.endswith(UNKNOWN_VCPUS)
    [finding] = _rds(check, _db("sqlserver-ee", "db.m7i.4xlarge", LicenseModel="license-included",
                                ProcessorFeatures=PF, **extra))
    expected = {"check_idle_instances": round(_month(1.424) + _month(0.046 * 4 + 0.375 * 4), 2),
                "check_oversized_instances": round(_month(1.424) - _month(0.712), 2),
                "check_multi_az_non_prod": round(_month(1.424) + WINDOWS_4, 2),
                "check_unused_read_replicas": round(_month(1.424) + _month(0.046 * 4 + 0.375 * 4), 2)}[check]
    assert finding.monthly_savings == expected
    assert not finding.risk.endswith(")")


def test_rds_002_multi_az_mysql_unchanged():
    [finding] = _rds("check_oversized_instances", _db("mysql", "db.r5.2xlarge", MultiAZ=True))
    assert finding.monthly_savings == round(2 * (_month(0.96) - _month(0.48)), 2)


def test_rds_001_licence_included_older_family_keeps_the_baseline_note():
    [finding] = _rds("check_idle_instances", _db("sqlserver-ee", "db.m6i.xlarge", LicenseModel="license-included"))
    assert finding.monthly_savings == _month(0.342) and finding.risk.endswith(LI_BASELINE)


# --------------------------------------------------------------------------
# 2. rds-002: Standard Developer's smallest sizes
# --------------------------------------------------------------------------

@pytest.mark.parametrize("klass,smallest", [
    ("db.x2m.xlarge", True), ("db.x2m.large", False), ("db.x2m.2xlarge", False),
    ("db.m7i.large", True), ("db.m7i.xlarge", False), ("db.r8a.large", True),
])
def test_smallest_size_of_standard_developer(klass, smallest):
    from kosty.providers.aws.services.rds.check_oversized_instances import _smallest_rds_size
    assert _smallest_rds_size(klass, "sqlserver-dev-se") is smallest


def test_rds_002_standard_developer_x2m_xlarge_is_not_downsized():
    """Bug: a Standard Developer db.x2m.xlarge (the smallest db.x2m) was told to move to
    db.x2m.large, which no SQL Server edition offers (orderable classes unreadable)."""
    db = _db("sqlserver-dev-se", "db.x2m.xlarge", LicenseModel="bring-your-own-license")
    assert _oversized(db) == []
    [finding] = _oversized(_db("sqlserver-dev-se", "db.x2m.2xlarge", LicenseModel="bring-your-own-license"))
    assert finding.monthly_savings == round(_month(3.804) - _month(1.902), 2)
    assert finding.risk == "Low CPU — downsize to db.x2m.xlarge"


# --------------------------------------------------------------------------
# 3. rds-002: a smaller class at the same price
# --------------------------------------------------------------------------

METALS = ["db.m6i.metal", "db.m6id.metal", "db.m6in.metal", "db.r6i.metal", "db.r6id.metal", "db.r6in.metal",
          "db.x2idn.metal", "db.x2iedn.metal"]


@pytest.mark.parametrize("klass", METALS)
def test_rds_002_smaller_class_at_the_same_price(klass):
    """Bug: "price unknown for db.r6i.24xlarge": the 24xlarge is priced, the same as the
    Oracle BYOL .metal (price list): moving to it saves nothing."""
    target = klass.replace(".metal", ".24xlarge")
    assert rds_monthly(klass, "oracle-ee", "bring-your-own-license") == rds_monthly(
        target, "oracle-ee", "bring-your-own-license") > 0
    [finding] = _oversized(_db("oracle-ee", klass, LicenseModel="bring-your-own-license"),
                           orderable=[klass.replace(".metal", ".large"), target, klass])
    assert finding.monthly_savings == 0
    assert finding.risk == f"Low CPU — downsize to {target} ({target} costs the same as {klass}: no saving)"


@pytest.mark.parametrize("prices,target,note", [
    ({}, "db.r5.xlarge", " (price unknown for db.r5.2xlarge)"),
    ({"db.r5.2xlarge": 10.0}, None, " (no smaller class known in its family: no saving computed)"),
    ({"db.r5.2xlarge": 10.0}, "db.r5.xlarge", " (price unknown for db.r5.xlarge)"),
    ({"db.r5.2xlarge": 10.0, "db.r5.xlarge": 10.0}, "db.r5.xlarge",
     " (db.r5.xlarge costs the same as db.r5.2xlarge: no saving)"),
    ({"db.r5.2xlarge": 10.0, "db.r5.xlarge": 10.01}, "db.r5.xlarge",
     " (db.r5.xlarge costs more than db.r5.2xlarge: no saving)"),
])
def test_no_saving_note(prices, target, note):
    from kosty.providers.aws.services.rds.check_oversized_instances import _no_saving_note
    assert _no_saving_note("db.r5.2xlarge", target, lambda klass: prices.get(klass, 0.0)) == note
