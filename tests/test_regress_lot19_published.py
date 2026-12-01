"""Regression tests for lot 19 (3.10.1): fixes to what 3.10.0 published.

- Organizations accounts carry `State` (the `Status` field is retired);
- organization failures keep their cause, so the exit code is 3 / 4, not 1;
- the Docker `latest` tag is only set for stable releases on main;
- savings shown per account / per service / per dashboard card add up to the
  deduplicated total (each physical resource is counted once, everywhere).
"""

import pathlib
import asyncio
import json
import os
import shutil
import subprocess
from unittest.mock import MagicMock, patch

import pytest
import yaml
from botocore.exceptions import ClientError
from click.testing import CliRunner

from tests.aws_stubs import ACCOUNT_ID

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


# --------------------------------------------------------------------------
# 1. Organizations: State replaces the retired Status
# --------------------------------------------------------------------------

def _scanner(**kwargs):
    from kosty.core.engine_scanner import EngineScanner
    with patch.object(EngineScanner, "_load_plugins"):
        return EngineScanner(True, ["us-east-1"], 2, session=MagicMock(), **kwargs)


def _org_session(pages):
    org = MagicMock()
    org.get_paginator.return_value.paginate.return_value = pages
    session = MagicMock()
    session.client.return_value = org
    return session


@pytest.mark.parametrize("accounts,expected", [
    # Only State (Status retired on September 9, 2026)
    ([{"Id": "111111111111", "State": "ACTIVE"}, {"Id": "222222222222", "State": "SUSPENDED"},
      {"Id": "333333333333", "State": "PENDING_CLOSURE"}], ["111111111111"]),
    # Only Status (older API answers)
    ([{"Id": "111111111111", "Status": "ACTIVE"}, {"Id": "222222222222", "Status": "SUSPENDED"}], ["111111111111"]),
    # Both: State wins
    ([{"Id": "111111111111", "State": "SUSPENDED", "Status": "ACTIVE"},
      {"Id": "222222222222", "State": "ACTIVE", "Status": "ACTIVE"}], ["222222222222"]),
])
def test_org_accounts_read_state(accounts, expected):
    """Bug: `acc['Status']` raised KeyError once ListAccounts stopped returning
    Status; the error was swallowed and the organization had no account to
    scan. Expected: State is read (Status as a fallback)."""
    scanner = _scanner()
    assert asyncio.run(scanner._list_org_accounts(_org_session([{"Accounts": accounts}]))) == expected


def _client_error(code, operation="ListAccounts"):
    return ClientError({"Error": {"Code": code, "Message": f"{code} message"}}, operation)


@pytest.mark.parametrize("code,exit_code", [("ExpiredToken", 3), ("AccessDeniedException", 4)])
def test_org_validation_failure_keeps_its_cause(tmp_path, code, exit_code):
    """Bug: an organization scan that failed validation recorded the fixed
    string "organization: access validation failed": expired credentials
    exited 1 instead of 3, a denied ListAccounts 1 instead of 4.
    Expected: the cause is part of the error, so the documented code wins."""
    from kosty.cli import cli
    from kosty.core.engine_scanner import EngineScanner
    config = tmp_path / "kosty.yaml"
    config.write_text("default: {}\n")
    session = MagicMock()
    session.client.return_value.list_accounts.side_effect = _client_error(code)
    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=session), \
            patch.object(EngineScanner, "_load_plugins"):
        outcome = CliRunner().invoke(cli, ["--config-file", str(config), "audit", "--organization"])
    assert outcome.exit_code == exit_code, outcome.output


def test_org_listing_failure_keeps_its_cause():
    """Bug: a failed ListAccounts became "organization: no account to scan"
    with no cause (exit 1 even for expired credentials). Expected: the error
    names the cause, so expired credentials give exit 3."""
    from kosty.core.exit_codes import exit_code_for_errors
    org = MagicMock()
    org.get_paginator.return_value.paginate.side_effect = _client_error("ExpiredToken")
    scanner = _scanner()
    scanner.session = MagicMock()
    scanner.session.client.return_value = org

    async def valid():
        return True

    scanner._validate_organization_access = valid
    result = asyncio.run(scanner.run_service_across_organization(service="ec2"))
    assert any(e.startswith("organization:") and "ExpiredToken" in e for e in result.errors), result.errors
    assert exit_code_for_errors(result.errors) == 3


# --------------------------------------------------------------------------
# 2. Docker: latest only for stable releases on main
# --------------------------------------------------------------------------

def _docker_workflow():
    with open(os.path.join(ROOT, ".github", "workflows", "docker-publish.yml"), encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def test_docker_latest_is_not_automatic():
    """Bug: docker/metadata-action's default flavor (latest=auto) adds `latest`
    to every stable semver tag, so the guarded raw rule had no effect: a patch
    release of an old branch moved `latest`. Expected: latest=false, and the
    raw rule enabled only from an "on main" step output."""
    steps = _docker_workflow()["jobs"]["build-and-push"]["steps"]
    meta = next(s for s in steps if str(s.get("uses", "")).startswith("docker/metadata-action"))
    assert "latest=false" in str(meta["with"].get("flavor", ""))
    latest_rule = [line for line in meta["with"]["tags"].splitlines() if "value=latest" in line]
    assert len(latest_rule) == 1
    assert "steps.on_main.outputs.on_main" in latest_rule[0]
    assert "target_commitish" not in latest_rule[0]  # unused when the tag already exists


def test_docker_on_main_is_decided_by_git_ancestry():
    """Expected: the "on main" decision comes from git (the tagged commit is
    an ancestor of origin/main), with the full history checked out."""
    steps = _docker_workflow()["jobs"]["build-and-push"]["steps"]
    checkout = next(s for s in steps if str(s.get("uses", "")).startswith("actions/checkout"))
    assert checkout.get("with", {}).get("fetch-depth") == 0
    on_main = next(s for s in steps if s.get("id") == "on_main")
    assert "merge-base --is-ancestor" in on_main["run"] and "origin/main" in on_main["run"]


# --------------------------------------------------------------------------
# 3. Savings: per account / per service add up to the deduplicated total
# --------------------------------------------------------------------------

def _item(service, resource, savings, **extra):
    item = {"AccountId": ACCOUNT_ID, "Region": "us-east-1", "Service": service.upper(), "ResourceId": resource,
            "type": "cost", "severity": "high", "Issue": "x", "monthly_savings": savings}
    item.update(extra)
    return item


def _reporter():
    from kosty.core.reporter import CostOptimizationReporter
    reporter = CostOptimizationReporter()
    # a stopped instance prices its 1000 GB gp2 volume (100), ebs-002 the same volume (20)
    reporter.add_results("ec2", "audit", [_item("ec2", "i-1", 100.0, priced_volumes={"vol-1": 100.0})], ACCOUNT_ID)
    reporter.add_results("ebs", "audit", [_item("ebs", "vol-1", 20.0), _item("ebs", "vol-2", 5.0)], ACCOUNT_ID)
    return reporter


def test_console_account_total_matches_the_headline():
    """Bug: the per-account "Total" and the "Top cost savings" lines added the
    per-service figures (100 + 25 = 125) while the headline counted vol-1 once
    (105). Expected: every figure agrees with the deduplicated total."""
    text = _reporter().generate_summary_report()
    assert "Potential Monthly Savings: $105.00" in text
    assert "Total: 3 issues, $105.00/mo" in text
    assert "EBS audit: 2 issues ($5.00/mo)" in text  # vol-1 is attributed to ec2-001 (larger saving)


def test_csv_rows_add_up_to_the_total(tmp_path, monkeypatch):
    """Bug: the CSV per-service rows counted vol-1 in both EC2 and EBS rows.
    Expected: rows add up to the deduplicated total."""
    import csv
    monkeypatch.chdir(tmp_path)
    name = _reporter().save_csv_report("out.csv")
    rows = list(csv.DictReader(pathlib.Path(name).read_text(encoding="utf-8").splitlines()))
    total = sum(float(r["Monthly Cost (USD)"].strip("$").replace(",", "")) for r in rows
                if r["Monthly Cost (USD)"] != "N/A")
    assert total == 105.0


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_dashboard_service_cards_add_up_to_the_total():
    """Bug: each dashboard service card summed monthly_savings per finding
    (an instance flagged by ec2-002 and ec2-003 counted twice) while the
    header used the deduplicated total. Expected: card totals add up to the
    header total, a resource counted in the card of its largest saving."""
    text = pathlib.Path(os.path.join(ROOT, "dashboard", "index.html")).read_text(encoding="utf-8")
    start, end = text.index("// kosty:data-begin"), text.index("// kosty:data-end")
    report = {"results": {ACCOUNT_ID: [
        _item("ec2", "i-1", 100.0), _item("ec2", "i-1", 50.0),          # idle + oversized: 100
        _item("ec2", "i-2", 80.0, priced_volumes={"vol-1": 80.0}),      # stopped: its volume
        _item("ebs", "vol-1", 16.0), _item("ebs", "vol-2", 4.0)]}}       # gp2 on vol-1, orphan vol-2
    script = text[start:end] + f"""
    const data = {json.dumps(report)};
    const groups = getGroupedIssues(data, 'cost');
    const cards = Object.fromEntries(groups.map(g => [g.service, g.totalMonthlySavings]));
    console.log(JSON.stringify([getStats(data, 'cost').totalMonthlySavings, cards,
                                getSavingsByService(data).values]));
    """
    out = subprocess.run(["node", "-e", script], capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stderr
    total, cards, bars = json.loads(out.stdout)
    assert total == 184.0
    assert cards == {"ec2": 180.0, "ebs": 4.0}
    assert sum(bars) == total
