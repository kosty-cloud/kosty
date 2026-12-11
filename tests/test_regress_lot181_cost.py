"""Regression tests of lot 181 (audit 48, cost).

1. SQL Server Developer Edition (`sqlserver-dev-ee`, created with the bring-your-own-license
   licence model: RDS User Guide, "Creating an RDS for SQL Server Developer Edition DB
   instance") was priced at the MySQL rate with no note: engine_price_note said nothing for
   every bring-your-own-license engine (0.95x to 1.75x low, 51 of its 97 classes unpriced).
   The SQL Server instance prices of the price list are used now: Developer Edition, SQL
   Server bring-your-own-media and, on the families whose licence is billed apart
   ("Unbundled Licensing"), licence-included SQL Server (with a note: the licence is not
   included); Oracle Standard Edition 2 licence-included too. Every engine still priced at
   the MySQL baseline says so (the engine x licence model matrix below);
2. rds-002's smallest sizes per engine lacked `sqlserver-dev-se` (its db.x2m starts at xlarge);
3. rds-002 said "price unknown for db.r6i.24xlarge" for an Oracle BYOL db.r6i.metal whose next
   smaller class is priced, the same as the metal one.

Prices: AWS Price List, AmazonRDS us-east-1 bulk file (2026-12-10), OnDemand, Single-AZ instance
rows ("InstanceUsage"); RDS Custom (Deployment Model "Custom") and Outposts rows left out.
"""
from unittest.mock import patch

import pytest

from kosty.providers.aws.services import _pricing
from kosty.providers.aws.services._pricing import HOURS_PER_MONTH, engine_price_note, rds_monthly
from tests.test_regress_lot178_cost import _db, _oversized, _rds

# SQL Server instance prices without the licence ("Unbundled Licensing" TRUE rows): the same
# price for every edition and licence model that offers the class. Class, $/hour, offered by
# E = Enterprise Developer, S = Standard Developer, M = Enterprise bring-your-own-media,
# N = Standard bring-your-own-media (licence-included Enterprise / Standard / Web on these
# families: the same instance prices, the licence billed apart)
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

FLAGS = {"E": ("sqlserver-dev-ee", "bring-your-own-license"), "S": ("sqlserver-dev-se", "bring-your-own-license"),
         "M": ("sqlserver-ee", "bring-your-own-media"), "N": ("sqlserver-se", "bring-your-own-media")}
UNBUNDLED = " (the SQL Server licence is billed apart, not included)"
LI_BASELINE = " (MySQL baseline price: this engine's licence-included price is usually higher)"
DIFFERS = " (MySQL baseline price: this engine's price differs)"


def _rows(text):
    return [entry.split() for line in text.strip().splitlines() for entry in line.split("|")]


def _month(hourly):
    return round(float(hourly) * HOURS_PER_MONTH, 2)


def test_the_price_list_is_read():
    rows = _rows(SQLSERVER)
    assert len(rows) == 83 and len(_rows(DEV_EE)) == 16 and len(_rows(ORACLE_SE2_LI)) == 48
    assert [sum(flag in r[2] for r in rows) for flag in "ESMN"] == [81, 54, 75, 54]


# --------------------------------------------------------------------------
# 1. SQL Server Developer Edition, bring-your-own-media, licence-included; Oracle SE2 LI
# --------------------------------------------------------------------------

@pytest.mark.parametrize("klass,hourly,flags", _rows(SQLSERVER), ids=lambda v: v if v.startswith("db.") else "")
def test_every_sqlserver_instance_class_is_priced(klass, hourly, flags):
    """Bug: SQL Server Developer Edition and bring-your-own-media at the MySQL rate (no note for
    Developer Edition), db.m8i / db.m8id / db.r8i / db.r8id / db.x2m unpriced."""
    for flag in flags:
        engine, model = FLAGS[flag]
        assert rds_monthly(klass, engine, model) == _month(hourly), (engine, model)
        assert engine_price_note(engine, model, klass) == ""


@pytest.mark.parametrize("klass,hourly,flags", _rows(SQLSERVER), ids=lambda v: v if v.startswith("db.") else "")
@pytest.mark.parametrize("engine", ["sqlserver-ee", "sqlserver-se", "sqlserver-web"])
@pytest.mark.parametrize("model", ["license-included", None])
def test_licence_included_sqlserver_unbundled_families(klass, hourly, flags, engine, model):
    """On the families whose SQL Server licence is billed apart, licence-included SQL Server
    pays the same instance price, plus the licence: the instance price, and a note."""
    assert rds_monthly(klass, engine, model) == _month(hourly)
    assert engine_price_note(engine, model, klass) == UNBUNDLED


@pytest.mark.parametrize("klass,hourly", _rows(DEV_EE), ids=lambda v: v if v.startswith("db.") else "")
@pytest.mark.parametrize("model", ["bring-your-own-license", "bring-your-own-media", "license-included", None])
def test_every_developer_edition_class_is_priced(klass, hourly, model):
    assert rds_monthly(klass, "sqlserver-dev-ee", model) == _month(hourly)
    assert engine_price_note("sqlserver-dev-ee", model, klass) == ""


@pytest.mark.parametrize("model", ["bring-your-own-license", "bring-your-own-media", "license-included", None])
@pytest.mark.parametrize("engine", ["sqlserver-dev-ee", "sqlserver-dev-se"])
def test_developer_edition_whatever_its_licence_model(model, engine):
    """Developer Edition has no licence fee: its price whatever LicenseModel says, no note."""
    assert rds_monthly("db.r8i.xlarge", engine, model) == _month(0.5)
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
    # an unlisted size of a listed family: the family scales its own price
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
    ("sqlserver-web", "license-included", "db.m8a.large", UNBUNDLED),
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
    ("SQLServer-EE ", " License-Included ", "db.r8a.large", UNBUNDLED),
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


def test_rds_003_licence_included_unbundled_class():
    [finding] = _rds("check_unused_read_replicas", _db("sqlserver-ee", "db.r8i.2xlarge", MultiAZ=True,
                                                        LicenseModel="license-included",
                                                        ReadReplicaSourceDBInstanceIdentifier="prod-db"))
    assert finding.monthly_savings == 2 * 730.0
    assert finding.risk == ("A replica nobody reads from: its whole instance cost is the saving (Multi-AZ: both"
                            " instances) (the SQL Server licence is billed apart, not included)")


def test_rds_004_oracle_se2_licence_included():
    [finding] = _rds("check_multi_az_non_prod", _db("oracle-se2", "db.r5.xlarge", MultiAZ=True,
                                                     LicenseModel="license-included"))
    assert finding.monthly_savings == _month(0.964)
    assert finding.risk == "The standby doubles the instance cost for dev/test HA: Single-AZ saves one instance"


def test_rds_004_sqlserver_byom():
    [finding] = _rds("check_multi_az_non_prod", _db("sqlserver-se", "db.m8i.xlarge", MultiAZ=True,
                                                     LicenseModel="bring-your-own-media"))
    assert finding.monthly_savings == _month(0.356) and "MySQL" not in finding.risk


def test_rds_001_licence_included_unbundled_class():
    [finding] = _rds("check_idle_instances", _db("sqlserver-web", "db.r8i.xlarge", LicenseModel="license-included"))
    assert finding.monthly_savings == _month(0.5)
    assert finding.risk == "Idle database: its whole cost is the saving" + UNBUNDLED


def test_rds_002_licence_included_unbundled_class():
    [finding] = _rds("check_oversized_instances", _db("sqlserver-ee", "db.m8i.2xlarge", LicenseModel="license-included"))
    assert finding.monthly_savings == round(_month(0.712) - _month(0.356), 2)
    assert finding.risk == "Low CPU — downsize to db.m8i.xlarge" + UNBUNDLED


def test_rds_004_licence_included_unbundled_class():
    [finding] = _rds("check_multi_az_non_prod", _db("sqlserver-se", "db.x2m.xlarge", MultiAZ=True,
                                                     LicenseModel="license-included"))
    assert finding.monthly_savings == _month(1.902) and finding.risk.endswith(UNBUNDLED)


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
                           orderable=[klass.replace(".metal", ".large")])
    assert finding.monthly_savings == 0
    assert finding.risk == f"Low CPU — downsize to {target} ({target} costs the same as {klass}: no saving)"


@pytest.mark.parametrize("prices,target,note", [
    ({}, "db.r5.xlarge", " (price unknown for db.r5.2xlarge)"),
    ({"db.r5.2xlarge": 10.0}, None, " (no smaller class known in its family: no saving computed)"),
    ({"db.r5.2xlarge": 10.0}, "db.r5.xlarge", " (price unknown for db.r5.xlarge)"),
    ({"db.r5.2xlarge": 10.0, "db.r5.xlarge": 10.0}, "db.r5.xlarge",
     " (db.r5.xlarge costs the same as db.r5.2xlarge: no saving)"),
])
def test_no_saving_note(prices, target, note):
    from kosty.providers.aws.services.rds.check_oversized_instances import _no_saving_note
    assert _no_saving_note("db.r5.2xlarge", target, lambda klass: prices.get(klass, 0.0)) == note
