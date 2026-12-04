"""Regression tests for lot 124 (3.13.1): rds-013 SQL Server Developer and
RDS Custom engines; bedrock-010 conditions pinning no account."""

import pytest

from tests.aws_stubs import ACCOUNT_ID


_SQL = ["sqlserver-dev-ee", "custom-sqlserver-ee", "custom-sqlserver-se", "custom-sqlserver-web", "custom-sqlserver-dev"]
_ORA = ["custom-oracle-ee", "custom-oracle-ee-cdb", "custom-oracle-se2", "custom-oracle-se2-cdb"]


@pytest.mark.parametrize("engine,version,flagged",
                         [(e, "13.00.6435.1.v1", True) for e in _SQL] + [(e, "14.00.3460.9.cev1", False) for e in _SQL]
                         + [(e, "18.my_cev1", True) for e in _ORA] + [(e, "19.my_cev1", False) for e in _ORA])
def test_rds013_developer_and_custom_engines(engine, version, flagged):
    from tests.test_regress_lot90_cost import _db, _run
    findings = _run("check_outdated_engine", "check_outdated_engine", [_db("d", engine, EngineVersion=version)])
    assert bool(findings) is flagged


@pytest.mark.parametrize("condition,expected", [
    # ANDed keys pinning different accounts: no one can match
    ({"StringEquals": {"aws:PrincipalAccount": "999999999999"},
      "ArnLike": {"aws:PrincipalArn": f"arn:aws:iam::{ACCOUNT_ID}:role/*"}}, []),
    ({"StringEquals": {"aws:PrincipalAccount": ["999999999999", "888888888888"]},
      "ArnLike": {"aws:PrincipalArn": "arn:aws:iam::888888888888:role/*"}}, ["888888888888"]),
    # a wildcard account in the ARN pins nothing: the account key decides
    ({"StringEquals": {"aws:PrincipalAccount": "999999999999"},
      "ArnLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/ci"}}, ["999999999999"]),
    ({"StringEquals": {"aws:PrincipalAccount": "999999999999"}}, ["999999999999"]),
    # review: one ARN with a wildcard account: the ARN key pins nothing
    ({"StringEquals": {"aws:PrincipalAccount": "999999999999"},
      "ArnLike": {"aws:PrincipalArn": ["arn:aws:iam::888888888888:role/x", "arn:aws:iam::*:role/ci"]}}, ["999999999999"]),
    # review: a negated operator is no pin
    ({"StringNotEquals": {"aws:PrincipalAccount": ACCOUNT_ID},
      "StringEquals": {"aws:PrincipalAccount": "999999999999"}}, ["999999999999"]),
])
def test_bedrock010_anded_conditions(condition, expected):
    from kosty.providers.aws.services.bedrock.check_cross_account_model_access import _external_accounts
    stmt = {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Condition": condition}
    assert _external_accounts(stmt, ACCOUNT_ID) == expected


def test_multi_profile_runner_binds_the_real_engine_scanner():
    """Test isolation (lot 124): a test patching EngineScanner while
    multi_profile_runner was first imported left its MagicMock bound there,
    and later --profiles tests ran it (they passed alone, failed after)."""
    from kosty.core import engine_scanner, multi_profile_runner
    assert multi_profile_runner.EngineScanner is engine_scanner.EngineScanner
