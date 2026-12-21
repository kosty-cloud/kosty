"""Regression tests for lot 81 (3.13.1, 20th audit): core findings."""

import pathlib
import asyncio
import glob
import json
from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError

from tests.test_regress_lot78_core import _ai, _cli


# --------------------------------------------------------------------------
# 1. ai audit --organization with no account left says so (lot 78 regression)
# --------------------------------------------------------------------------

def test_ai_audit_without_any_account_says_so(tmp_path, monkeypatch):
    """Bug (lot 78): exit 1 with no message ("every account excluded")."""
    result = _ai(tmp_path, monkeypatch, ["organization: no account to scan"])
    assert result.exit_code == 1 and "no account to scan" in result.output


# --------------------------------------------------------------------------
# 2. regions: [] only refused when it is the list the run uses
# --------------------------------------------------------------------------

@pytest.mark.parametrize("config,profile,cli_args,regions", [
    ("default:\n  regions: []\nprofiles:\n  prod:\n    region: eu-west-1\n", "prod", {}, ["eu-west-1"]),
    ("default:\n  regions: []\n", None, {"regions": "us-west-2"}, ["us-west-2"]),
    ("default:\n  regions: []\nprofiles:\n  a:\n    regions: [eu-west-3]\n", "a", {}, ["eu-west-3"]),
])
def test_empty_regions_overridden_is_fine(tmp_path, config, profile, cli_args, regions):
    """Bug (lot 78): regions: [] in the default block was refused even when a
    profile or --regions gave the regions (3.13.0 scanned them; --profiles
    failed as a whole)."""
    from kosty.core.config import ConfigManager, resolve_run_settings
    (tmp_path / "kosty.yaml").write_text(config)
    manager = ConfigManager(config_file=str(tmp_path / "kosty.yaml"), profile=profile or "default")
    assert resolve_run_settings(manager, cli_args, {})["regions"] == regions


@pytest.mark.parametrize("config,args", [
    ("default:\n  regions: []\n", ["ec2", "audit"]),
    ("profiles:\n  prod:\n    regions: []\n", ["ec2", "audit", "--profile", "prod"]),
])
def test_empty_regions_used_is_refused(tmp_path, monkeypatch, config, args):
    result = _cli(tmp_path, monkeypatch, args, config=config)
    assert result.exit_code == 1 and "'regions' is empty" in result.output


def test_empty_regions_message_names_the_block(tmp_path, monkeypatch):
    result = _cli(tmp_path, monkeypatch, ["ec2", "audit", "--profile", "prod"],
                  config="profiles:\n  prod:\n    regions: []\n")
    assert "'prod' profile" in result.output


# --------------------------------------------------------------------------
# 3. Public exposure findings carry the resource's ARN
# --------------------------------------------------------------------------

@pytest.mark.parametrize("rtype,rid,details,expected", [
    ("S3", "logs", None, "arn:aws:s3:::logs"),
    ("EC2", "i-1", None, "arn:aws:ec2:us-east-1:123456789012:instance/i-1"),
    ("EBS Snapshot", "snap-1", None, "arn:aws:ec2:us-east-1::snapshot/snap-1"),
    ("ALB/NLB", "web", {"ARN": "arn:aws:elasticloadbalancing:us-east-1:1:loadbalancer/app/web/x"},
     "arn:aws:elasticloadbalancing:us-east-1:1:loadbalancer/app/web/x"),
    ("API Gateway", "i-api", None, ""),
])
def test_public_exposure_findings_have_arns(rtype, rid, details, expected):
    """Bug: exclude.arns removed a bucket's or snapshot's findings but not its
    exposure finding (no ARN)."""
    from kosty.providers.aws.services.public_exposure import check_public_exposure as mod
    item = {"ResourceId": rid, "ResourceType": rtype, "Region": "us-east-1", "AccountId": "123456789012",
            "Issue": "x", "severity": "high", "Details": details or {}}
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    with patch.object(PublicExposureService, "audit", return_value=[item]):
        [finding] = mod.check_public_exposure(session=MagicMock(), region="us-east-1")
    assert finding.arn == expected


# --------------------------------------------------------------------------
# 4. ai audit JSON: each refused account once
# --------------------------------------------------------------------------

def test_ai_audit_json_errors_are_deduplicated(tmp_path, monkeypatch):
    from kosty.providers.aws import session_utils
    from kosty.core.models import ScanResult
    from tests.test_regress_lot78_core import _cli as cli
    errors = ["111111111111: account not scanned: ClientError: AccessDenied"]
    session = MagicMock()
    session.get_credentials.return_value = object()
    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=session), \
            patch.object(session_utils, "rejected_credentials", return_value=""), \
            patch("kosty.cli.ai_commands._report_account", return_value="org"), \
            patch("kosty.cli.ai_commands._run_scan", side_effect=lambda *a, **k: ScanResult(errors=list(errors))):
        cli(tmp_path, monkeypatch, ["ai", "audit", "--organization", "--output", "json"])
    [report] = glob.glob(str(tmp_path / "**" / "kosty_ai_*.json"), recursive=True)
    assert json.loads(pathlib.Path(report).read_text(encoding="utf-8"))["errors"].count(errors[0]) == 1


# --------------------------------------------------------------------------
# 5. A refused role into --org-admin-account-id is named
# --------------------------------------------------------------------------

def test_org_admin_assume_role_failure_names_the_role(capsys):
    from kosty.core.engine_scanner import EngineScanner
    scanner = EngineScanner(True, ["us-east-1"], 2, org_admin_account_id="222222222222",
                            session=MagicMock(), load_plugins=False)
    error = ClientError({"Error": {"Code": "AccessDenied", "Message": "not\nauthorized"}}, "AssumeRole")
    with patch.object(EngineScanner, "_org_session", side_effect=error):
        assert asyncio.run(scanner._validate_organization_access()) is False
    err = capsys.readouterr().err
    assert "OrganizationAccountAccessRole in account 222222222222" in err
    assert "Insufficient permissions to access Organizations API" not in err


# --------------------------------------------------------------------------
# 6. Profiles differing by case write different reports; 7. one-line reasons
# --------------------------------------------------------------------------

def test_profiles_differing_by_case_get_distinct_report_names():
    from kosty.core.multi_profile_runner import MultiProfileRunner
    names = {MultiProfileRunner._safe_filename(p, ["Prod", "prod", "dev"]) for p in ("Prod", "prod")}
    assert len({n.lower() for n in names}) == 2
    assert MultiProfileRunner._safe_filename("dev", ["Prod", "prod", "dev"]) == "dev"


def test_profile_with_several_config_errors_is_one_line(tmp_path, monkeypatch):
    result = _cli(tmp_path, monkeypatch, ["audit", "--profiles", "--output", "json"],
                  config="profiles:\n  a:\n    regions: [nowhere-1]\n    max_workers: -1\n")
    lines = [line for line in result.output.splitlines() if "max_workers" in line]
    assert lines and all(line.startswith("[a]") for line in lines)


# --------------------------------------------------------------------------
# 8. public-exposure with AWS unreachable: exit 5, without stderr noise
# --------------------------------------------------------------------------

def _exposure_audit(fail_all, contained=None):
    from botocore.exceptions import EndpointConnectionError
    from kosty.providers.aws.error_utils import collect_contained_errors
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    session = MagicMock()
    client = MagicMock()
    unreachable = EndpointConnectionError(endpoint_url="https://x.amazonaws.com")
    session.client.return_value = client
    client.get_paginator.side_effect = unreachable
    client.can_paginate.return_value = True
    for name in ("describe_instances", "describe_load_balancers", "list_buckets", "describe_db_instances",
                 "list_distributions", "list_domain_names", "describe_clusters", "list_topics", "list_queues",
                 "describe_repositories", "list_functions", "get_rest_apis", "list_clusters",
                 "describe_db_snapshots", "describe_db_cluster_snapshots", "describe_snapshots"):
        getattr(client, name).side_effect = unreachable
    from kosty.providers.aws.services.public_exposure import service as pe
    with patch.object(pe, "get_account_id", return_value="123456789012"):
        with collect_contained_errors("aws-exposure-001", "us-east-1") as collector:
            try:
                if fail_all:
                    return PublicExposureService().audit(session, "us-east-1", primary_region="us-east-1")
                with patch.object(PublicExposureService, "_check_sqs_public", return_value=[]):
                    return PublicExposureService().audit(session, "us-east-1", primary_region="us-east-1")
            finally:
                if contained is not None:
                    contained.extend(collector.messages)


def test_public_exposure_unreachable_fails_the_check(capsys):
    """Bug (lot 81): every section contained its EndpointConnectionError: "no
    exposure", exit 0 (CLI_REFERENCE: 5), and 14 "Error checking ..." lines per region.

    Lot 81 made the check itself raise; lot 136 (maintainer's decision) drops that
    per-check raise: one unreachable region then failed the whole aws-exposure-001
    check, so `kosty audit` / `public-exposure` exited 5 on a partial outage (the
    3.13.1 rule is 0 + warnings). The sections' errors are now contained, like in
    every other check, and the engine's scan-wide rule (lot 132) still gives 5 when
    AWS answered nothing (test_public_exposure_unreachable_everywhere_exits_5,
    tests/test_regress_lot136_core.py). Still holds: no stderr noise, and the
    errors are recorded as "AWS could not answer"."""
    from kosty.core.exit_codes import is_unreachable_error
    from kosty.providers.aws.error_utils import CONTAINED_SUFFIX
    contained = []
    assert _exposure_audit(fail_all=True, contained=contained) == []
    assert contained and all(m.endswith(CONTAINED_SUFFIX) and is_unreachable_error(m) for m in contained)
    assert "Error checking" not in capsys.readouterr().err


def test_public_exposure_one_section_answering_is_not_a_failure():
    assert _exposure_audit(fail_all=False) == []


# --------------------------------------------------------------------------
# 9. Surviving mutants of lots 76-80
# --------------------------------------------------------------------------

def test_engine_keeps_the_arn_a_check_set():
    from kosty.core.engine import ScanEngine
    from kosty.core.models import Finding, FindingType, Severity
    arn = "arn:aws:rds:us-east-1:123456789012:db:prod"
    finding = Finding(check_id="aws-rds-001", service="RDS", resource_id="prod", region="us-east-1",
                      account_id="123456789012", issue="i", severity=Severity.LOW, finding_type=FindingType.COST,
                      risk="r", arn=arn)
    with patch.object(ScanEngine, "_execute_check", return_value=([finding], [])):
        findings, _c, _e = ScanEngine(max_workers=1)._timed_check({"metadata": MagicMock()}, MagicMock(), "us-east-1")
    assert findings[0].arn == arn


@pytest.mark.parametrize("section,item,key", [
    ("_check_ec2_public_ips", {"Reservations": None}, "ec2"),
    ("_check_redshift", None, "redshift"),
])
def test_unreadable_groups_are_unknown_for_ec2_and_redshift(section, item, key):
    from kosty.providers.aws.error_utils import collect_contained_errors
    from kosty.providers.aws.services.public_exposure import service as pe
    instance = {"InstanceId": "i-1", "InstanceType": "t3.micro", "PublicIpAddress": "1.2.3.4", "SecurityGroups": [{"GroupId": "sg-1"}],
                "MetadataOptions": {"HttpTokens": "required"}}
    cluster = {"ClusterIdentifier": "c1", "PubliclyAccessible": True, "Encrypted": True,
               "VpcSecurityGroups": [{"VpcSecurityGroupId": "sg-1"}, {"VpcSecurityGroupId": "sg-2"}]}
    rows = [{"Instances": [instance]}] if key == "ec2" else [cluster]
    with patch.object(pe, "iter_items", return_value=iter(rows)), \
            patch.object(pe, "get_account_id", return_value="123456789012"), \
            patch.object(pe, "security_groups_contained", return_value={}):
        with collect_contained_errors("t", "us-east-1"):
            [finding] = getattr(pe.PublicExposureService(), section)(MagicMock(), "us-east-1")
    assert "SG sg-1 unknown" in finding["Issue"]
    if key == "redshift":
        assert "SG sg-2 unknown" in finding["Issue"]


@pytest.mark.parametrize("service,resource,region,expected", [
    ("SG", "sg-1", "us-gov-west-1", "arn:aws-us-gov:ec2:us-gov-west-1:123456789012:security-group/sg-1"),
    ("EIP", "eipalloc-1", "us-east-1", "arn:aws:ec2:us-east-1:123456789012:elastic-ip/eipalloc-1"),
    ("NAT", "nat-1", "us-east-1", "arn:aws:ec2:us-east-1:123456789012:natgateway/nat-1"),
    ("Snapshots", "snap-1", "us-east-1", "arn:aws:ec2:us-east-1::snapshot/snap-1"),
    ("EC2", "arn:aws:ec2:us-east-1:1:instance/i-1", "us-east-1", "arn:aws:ec2:us-east-1:1:instance/i-1"),
    ("Lambda", "fn", "us-east-1", ""),
])
def test_derived_arns_by_service(service, resource, region, expected):
    from kosty.core.models import Finding, FindingType, Severity
    from kosty.providers.aws.arn_utils import derived_arn
    finding = Finding(check_id="x", service=service, resource_id=resource, region=region, account_id="123456789012",
                      issue="i", severity=Severity.LOW, finding_type=FindingType.COST, risk="r")
    assert derived_arn(finding) == expected


@pytest.mark.parametrize("name,kind", [("instance-profile/*", "instance-profile"), ("role/?*", "role"),
                                       ("role?x", "role"), ("r*", None)])
def test_iam_kind(name, kind):
    from kosty.providers.aws.services.iam._permissions import _iam_kind
    assert _iam_kind(name) == kind


def test_iam_012_principal_star_pinned_to_another_account_and_org_is_fine():
    from kosty.providers.aws.services.iam.check_cross_account_no_external_id import _org_pinned
    assert _org_pinned({"StringEquals": {"aws:PrincipalOrgID": "o-abc123"}})
    assert not _org_pinned({"StringEquals": {"aws:PrincipalAccount": "999999999999"}})
