"""Regression tests for lot 128 (3.13.1): --profiles totals counting a resource
once per profile, ec2-001 pricing a Multi-Attach volume another instance uses,
rds-002 and the smallest db.c6gd size. Offline: reporters filled by hand,
Stubber, MagicMock."""

import json
from unittest.mock import MagicMock, patch

import pytest

from kosty.core.models import Finding, FindingType, Severity
from kosty.core import multi_profile_runner as mpr
from kosty.core.multi_profile_runner import MultiProfileRunner
from kosty.core.reporter import CostOptimizationReporter
from tests.aws_stubs import StubbedAWS

A, B = "111111111111", "222222222222"


# --------------------------------------------------------------------------
# 1. --profiles summary: a resource seen by several profiles counted once
# --------------------------------------------------------------------------

def _item(resource="i-0abc", account=A, check="aws-ec2-002", savings=70.08, region="us-east-1", **kw):
    finding = Finding(check_id=check, service=kw.pop("service", "EC2"), resource_id=resource, region=region,
                      account_id=account, issue=kw.pop("issue", "Idle"), severity=Severity.HIGH,
                      finding_type=FindingType.COST, monthly_savings=savings, **kw)
    return finding.to_dict()


def _result(*items, total_issues=None, total_savings=None):
    """A successful profile result, as _run_profile_audit returns it."""
    from kosty.core.models import total_savings_of
    rep = CostOptimizationReporter()
    by_account = {}
    for item in items:
        account = item.get("AccountId") if isinstance(item, dict) else None
        by_account.setdefault(account or "current", []).append(item)
    for account, group in by_account.items():
        rep.add_results("ec2", "audit", group, account_id=account)
    return {"status": "success", "reporter": rep, "errors": [], "timestamp": "t",
            "total_issues": len(items) if total_issues is None else total_issues,
            "total_savings": (total_savings_of(i for i in items if isinstance(i, dict))
                              if total_savings is None else total_savings)}


def _summary(**results):
    runner = MultiProfileRunner.__new__(MultiProfileRunner)
    runner.profiles = list(results)
    runner.results = results
    runner.errors = {}
    return runner, runner._generate_summary()


def test_two_profiles_of_one_account_count_a_resource_once():
    """Bug: the summary added each profile's totals: one idle instance seen by
    'prod-readonly' and 'prod-admin' was $140.16 and 2 issues."""
    _runner, summary = _summary(**{"prod-readonly": _result(_item()), "prod-admin": _result(_item())})
    assert (summary["total_issues"], summary["total_savings"]) == (1, 70.08)
    # the per-profile lines keep their own figures
    assert summary["profiles"]["prod-readonly"]["savings"] == 70.08
    assert summary["profiles"]["prod-admin"]["issues"] == 1
    assert summary["totals_note"] == mpr.TOTALS_NOTE


def test_different_accounts_are_still_added():
    _runner, summary = _summary(a=_result(_item(account=A)), b=_result(_item(account=B)))
    assert (summary["total_issues"], summary["total_savings"]) == (2, 140.16)


def test_organization_profile_and_member_account_profile():
    """The org profile sees accounts A and B, the member profile A: A once."""
    org = _result(_item(account=A), _item("i-b", account=B, savings=10))
    member = _result(_item(account=A))
    _runner, summary = _summary(org=org, member=member)
    assert (summary["total_issues"], summary["total_savings"]) == (2, 80.08)


def test_single_profile_totals_unchanged():
    """ec2-002 and ec2-003 on one instance: one saving (the largest), two issues;
    two findings of one check on one resource stay two."""
    items = [_item(), _item(check="aws-ec2-003", savings=30.0),
             _item("sg-1", check="aws-ec2-010", savings=0, issue="Port 22 open"),
             _item("sg-1", check="aws-ec2-010", savings=0, issue="Port 3389 open")]
    result = _result(*items)
    _runner, summary = _summary(only=result)
    assert (summary["total_issues"], summary["total_savings"]) == (4, 70.08)
    assert (summary["total_issues"], summary["total_savings"]) == (result["total_issues"], result["total_savings"])


def test_largest_count_of_one_profile_is_kept():
    """Two findings of a check on a resource in one profile, one in the other: 2."""
    two = _result(_item("sg-1", check="aws-ec2-010", savings=0, issue="22"),
                  _item("sg-1", check="aws-ec2-010", savings=0, issue="3389"))
    one = _result(_item("sg-1", check="aws-ec2-010", savings=0, issue="22"))
    assert _summary(a=two, b=one)[1]["total_issues"] == 2
    assert _summary(a=one, b=two)[1]["total_issues"] == 2


@pytest.mark.parametrize("other,issues,savings", [
    (dict(region="eu-west-1"), 2, 140.16),              # another region: another instance
    (dict(resource="i-0def"), 2, 140.16),                # another resource
    (dict(check="aws-ec2-003", savings=30.0), 2, 70.08),  # another check: one saving per resource
    (dict(savings=80.0), 1, 80.0),                       # the largest saving of the resource
])
def test_finding_identity(other, issues, savings):
    _runner, summary = _summary(a=_result(_item()), b=_result(_item(**other)))
    assert (summary["total_issues"], summary["total_savings"]) == (issues, savings)


def test_findings_identified_by_arn_without_resource_id():
    arn = "arn:aws:s3:::bucket"
    same = _summary(a=_result(_item("", arn=arn, savings=5)), b=_result(_item("", arn=arn, savings=5)))[1]
    other = _summary(a=_result(_item("", arn=arn, savings=0)),
                     b=_result(_item("", arn=arn + "2", savings=0)))[1]
    assert (same["total_issues"], same["total_savings"]) == (1, 5.0)
    assert other["total_issues"] == 2


def test_findings_without_account_id_stay_their_profiles():
    """Without an account id nothing shows two profiles scanned one account."""
    _runner, summary = _summary(a=_result(_item(account="")), b=_result(_item(account="")))
    assert (summary["total_issues"], summary["total_savings"]) == (2, 140.16)


def test_account_of_the_reporter_when_the_item_has_none():
    """The reporter's account key identifies an item without AccountId."""
    def result():
        rep = CostOptimizationReporter()
        rep.add_results("ec2", "audit", [_item(account="")], account_id=A)
        return {"status": "success", "reporter": rep, "errors": [], "timestamp": "t",
                "total_issues": 1, "total_savings": 70.08}
    _runner, summary = _summary(a=result(), b=result())
    assert (summary["total_issues"], summary["total_savings"]) == (1, 70.08)


def test_account_of_the_item_before_the_reporter_key():
    """The finding's own account id decides, not the reporter group it sits in."""
    def result(group):
        rep = CostOptimizationReporter()
        rep.add_results("ec2", "audit", [_item(account=B)], account_id=group)
        return {"status": "success", "reporter": rep, "errors": [], "timestamp": "t",
                "total_issues": 1, "total_savings": 70.08}
    _runner, summary = _summary(a=result(A), b=result(B))
    assert (summary["total_issues"], summary["total_savings"]) == (1, 70.08)


def test_results_without_reporter_keep_the_plain_sum():
    plain = {"status": "success", "reporter": None, "errors": [], "timestamp": "t",
             "total_issues": 3, "total_savings": 12.5}
    _runner, summary = _summary(a=plain, b=dict(plain), c=_result(_item()))
    assert (summary["total_issues"], summary["total_savings"]) == (7, 95.08)
    mocked = dict(plain, reporter=MagicMock())   # no results dict: its totals
    assert _summary(a=mocked, b=dict(mocked))[1]["total_issues"] == 6


def test_issues_counted_without_their_items_are_kept():
    """A count above the items listed (non-dict items) stays the profile's own."""
    result = _result(_item(), object(), total_issues=2, total_savings=70.08)
    _runner, summary = _summary(a=result, b=_result(_item()))
    assert (summary["total_issues"], summary["total_savings"]) == (2, 70.08)
    short = _result(_item(), total_issues=0)   # never fewer than its items
    assert _summary(a=short)[1]["total_issues"] == 1


def test_console_and_json_summary_say_so(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)   # reports are confined to the current directory (lot 169)
    runner, _summary_ = _summary(**{"prod-readonly": _result(_item()), "prod-admin": _result(_item())})
    runner.print_summary()
    out = capsys.readouterr().out
    assert "Total Savings: $70.08/month" in out and mpr.TOTALS_NOTE in out
    files = runner.save_reports(output_format="json", output_dir=str(tmp_path))
    [summary_file] = [f for f in files if "kosty_summary_" in f]
    with open(summary_file) as fh:
        data = json.load(fh)
    assert (data["total_issues"], data["total_savings"], data["totals_note"]) == (1, 70.08, mpr.TOTALS_NOTE)


# --------------------------------------------------------------------------
# 2. ec2-001: a Multi-Attach volume another instance uses is no saving
# --------------------------------------------------------------------------

def _volume(volume_id, *attachments, size=500, vtype="io2", iops=20000):
    return {"VolumeId": volume_id, "Size": size, "VolumeType": vtype, "Iops": iops, "State": "in-use",
            "MultiAttachEnabled": len(attachments) > 1,
            "Attachments": [dict({"VolumeId": volume_id, "State": "attached"}, **a) for a in attachments]}


def _stopped(*volumes):
    from kosty.providers.aws.services.ec2.check_stopped_instances import check_stopped_instances
    aws = StubbedAWS()
    ec2 = aws.stub("ec2")
    ec2.add_response("describe_instances", {"Reservations": [{"Instances": [{
        "InstanceId": "i-stopped", "InstanceType": "m5.large",
        "StateTransitionReason": "User initiated (2026-01-01 10:00:00 GMT)",
        "BlockDeviceMappings": [{"DeviceName": f"/dev/sd{chr(102 + n)}", "Ebs": {"VolumeId": v["VolumeId"]}}
                                for n, v in enumerate(volumes)]}]}]})
    ec2.add_response("describe_volumes", {"Volumes": list(volumes)})
    with aws:
        [finding] = check_stopped_instances(session=aws.session, region=aws.region)
    return finding


def test_shared_multi_attach_volume_is_not_a_saving():
    """Bug: the whole io2 volume (storage + IOPS, $1,362.50) was the saving of
    the stopped instance although a running node uses it."""
    finding = _stopped(_volume("vol-shared", {"InstanceId": "i-stopped"}, {"InstanceId": "i-running"}))
    assert finding.monthly_savings == 0
    assert finding.details["priced_volumes"] == {}
    assert finding.details["shared_volumes"] == {"vol-shared": ["i-running"]}
    assert finding.risk == ("EBS volumes still billed while instance is stopped (vol-shared also attached to "
                            "i-running: not counted, billed as long as the other instance uses it)")


def test_own_volumes_still_priced_next_to_a_shared_one():
    from kosty.providers.aws.services._pricing import ebs_volume_monthly
    own = _volume("vol-own", {"InstanceId": "i-stopped"}, size=100, vtype="gp3", iops=3000)
    shared = _volume("vol-shared", {"InstanceId": "i-stopped"}, {"InstanceId": "i-b"}, {"InstanceId": "i-a"})
    finding = _stopped(own, shared)
    assert finding.monthly_savings == ebs_volume_monthly(own) == 8.0
    assert finding.details["priced_volumes"] == {"vol-own": 8.0}
    assert finding.details["shared_volumes"] == {"vol-shared": ["i-a", "i-b"]}
    assert "vol-shared also attached to i-a, i-b: not counted" in finding.risk


@pytest.mark.parametrize("attachments", [
    [{"InstanceId": "i-stopped"}],                                          # plain volume
    [{"InstanceId": "i-stopped"}, {"InstanceId": "i-stopped"}],             # itself only
    [{"InstanceId": "i-stopped"}, {"InstanceId": "i-old", "State": "detached"}],
    [{"InstanceId": "i-stopped"}, {"InstanceId": "i-old", "State": "detaching"}],
    [{"InstanceId": "i-stopped"}, {"State": "attached"}],                   # no instance named
    [],
])
def test_volumes_not_shared_are_priced(attachments):
    volume = _volume("vol-1", size=100, vtype="gp3", iops=3000)
    volume["Attachments"] = [dict({"VolumeId": "vol-1", "State": "attached"}, **a) for a in attachments]
    finding = _stopped(volume)
    assert finding.monthly_savings == 8.0
    assert "shared_volumes" not in finding.details
    assert finding.risk == "EBS volumes still billed while instance is stopped"


@pytest.mark.parametrize("state", ["attached", "attaching", "busy"])
def test_other_attachment_states_share_the_volume(state):
    finding = _stopped(_volume("vol-1", {"InstanceId": "i-stopped"}, {"InstanceId": "i-b", "State": state}))
    assert finding.monthly_savings == 0


def test_volumes_without_attachments_or_id():
    from kosty.providers.aws.services.ec2 import check_stopped_instances as mod
    _attached_ebs = mod._attached_ebs
    plain = {"VolumeId": "vol-1", "Size": 100, "VolumeType": "gp3", "Iops": 3000}   # no Attachments key
    null = {"VolumeId": "vol-2", "Size": 100, "VolumeType": "gp3", "Iops": 3000, "Attachments": None}
    ec2 = MagicMock()
    with patch.object(mod, "iter_items", return_value=iter([plain, null, {"Size": 5, "VolumeType": "gp3"}])):
        shared = {}
        result = _attached_ebs(ec2, {"InstanceId": "i-1", "BlockDeviceMappings": [{"Ebs": {"VolumeId": "vol-1"}}]},
                               shared)
    assert result == (205, 16.0, {"vol-1": 8.0, "vol-2": 8.0}) and shared == {}


def test_several_shared_volumes_and_instances_in_the_note():
    others = [{"InstanceId": f"i-{c}"} for c in "fedcba"]
    finding = _stopped(_volume("vol-1", {"InstanceId": "i-stopped"}, *others),
                       _volume("vol-2", {"InstanceId": "i-stopped"}, {"InstanceId": "i-z"}))
    assert finding.details["shared_volumes"] == {"vol-1": ["i-a", "i-b", "i-c", "i-d", "i-e", "i-f"],
                                                 "vol-2": ["i-z"]}
    assert ("(vol-1 also attached to i-a, i-b, i-c, i-d, i-e, i-f; vol-2 also attached to i-z: not counted"
            in finding.risk)


def test_attached_ebs_without_shared_argument():
    from kosty.providers.aws.services.ec2 import check_stopped_instances as mod
    _attached_ebs = mod._attached_ebs
    ec2 = MagicMock()
    with patch.object(mod, "iter_items",
               return_value=iter([_volume("vol-s", {"InstanceId": "i-1"}, {"InstanceId": "i-2"}, size=10)])):
        gb, cost, priced = _attached_ebs(ec2, {"InstanceId": "i-1",
                                               "BlockDeviceMappings": [{"Ebs": {"VolumeId": "vol-s"}}]})
    assert (gb, cost, priced) == (10, 0.0, {})


def test_shared_volume_not_counted_by_the_totals_either():
    """The report totals do not count the shared volume either."""
    from kosty.core.models import total_savings_of
    finding = _stopped(_volume("vol-shared", {"InstanceId": "i-stopped"}, {"InstanceId": "i-running"}))
    assert total_savings_of([finding]) == 0


# --------------------------------------------------------------------------
# 3. rds-002: db.c6gd starts at medium; every family of the price tables
# --------------------------------------------------------------------------

def _rds(instance_class, orderable=None):
    from kosty.providers.aws.services.rds import check_oversized_instances as mod
    from tests.test_regress_lot44_cost import OLD
    members = [{"DBInstanceIdentifier": f"orders-{i}", "DBInstanceClass": instance_class, "Engine": "mysql",
                "EngineVersion": "8.0.40", "DBInstanceStatus": "available", "InstanceCreateTime": OLD,
                "MultiAZ": False, "DBClusterIdentifier": "orders",
                "DBInstanceArn": f"arn:aws:rds:us-east-1:123456789012:db:orders-{i}"} for i in range(3)]
    session = MagicMock()
    paginate = session.client.return_value.get_paginator.return_value.paginate
    if isinstance(orderable, Exception):
        paginate.side_effect = orderable
    else:
        paginate.return_value = iter(orderable or [])   # no orderable answer
    with patch.object(mod, "iter_items", return_value=iter(members)), \
            patch.object(mod, "get_account_id", return_value="123456789012"), \
            patch.object(mod, "handle_check_error"), \
            patch.object(mod, "metric_values", side_effect=lambda cw, q, *a, **k: {x[0]: [2.0] for x in q}):
        return mod.check_oversized_instances(session=session, region="us-east-1")


@pytest.mark.parametrize("orderable", [None, RuntimeError("throttled")])
def test_smallest_c6gd_is_not_downsized(orderable):
    """Bug: without the orderable list db.c6gd.medium was told to move to
    db.c6gd.small (no such class) with "price unknown"."""
    assert _rds("db.c6gd.medium", orderable) == []


@pytest.mark.parametrize("orderable", [None, RuntimeError("throttled")])
def test_c6gd_large_moves_to_medium(orderable):
    """Bug: db.c6gd.large was skipped as the smallest of its family."""
    from kosty.providers.aws.services._pricing import rds_cluster_monthly
    [finding] = _rds("db.c6gd.large", orderable)
    assert "db.c6gd.medium" in finding.risk and "price unknown" not in finding.risk
    assert finding.monthly_savings == round(rds_cluster_monthly("db.c6gd.large")
                                            - rds_cluster_monthly("db.c6gd.medium"), 2) > 0


def _families():
    from kosty.providers.aws.services._pricing import RDS_CLUSTER_HOURLY, RDS_HOURLY
    families = {}
    for klass in list(RDS_HOURLY) + list(RDS_CLUSTER_HOURLY):
        family, _, size = klass.rpartition(".")
        families.setdefault(family, set()).add(size)
    return sorted(families.items())


@pytest.mark.parametrize("family,sizes", _families())
def test_smallest_size_rule_matches_the_price_tables(family, sizes):
    """For every family of the RDS price tables: its smallest listed size is the
    smallest of the rule, no larger size is, and the downsizing ladder never
    goes below it (a class that does not exist, "price unknown")."""
    from kosty.providers.aws.services._pricing import (RDS_CLUSTER_HOURLY, RDS_HOURLY, _size_units,
                                                       next_smaller_size, rds_cluster_monthly, rds_monthly)
    from kosty.providers.aws.services.rds.check_oversized_instances import _smallest_rds_size
    smallest = min(sizes, key=_size_units)
    assert _smallest_rds_size(f"{family}.{smallest}")
    for size in sizes - {smallest}:
        klass = f"{family}.{size}"
        assert not _smallest_rds_size(klass)
        target = next_smaller_size(klass)
        assert target and _size_units(target.rpartition(".")[2]) >= _size_units(smallest), (klass, target)
        if klass in RDS_HOURLY:
            assert rds_monthly(target) > 0, (klass, target)
        if klass in RDS_CLUSTER_HOURLY:
            assert rds_cluster_monthly(target) > 0, (klass, target)


def test_the_table_audit_covers_c6gd():
    assert ("db.c6gd" in dict(_families())) and len(_families()) >= 25


# --------------------------------------------------------------------------
# Pre-merge review of lot 128
# --------------------------------------------------------------------------

def test_two_stopped_instances_sharing_a_volume_free_it_once():
    """Review: both stopped and reported: deleting both frees the volume (the
    base counted it once by its volume id; lot 128 dropped it to $0)."""
    from kosty.core.models import total_savings_of
    from kosty.providers.aws.services._pricing import ebs_volume_monthly
    from kosty.providers.aws.services.ec2.check_stopped_instances import check_stopped_instances
    vol = _volume("vol-ma", {"InstanceId": "i-1"}, {"InstanceId": "i-2"}, size=100, iops=3000)
    aws = StubbedAWS()
    ec2 = aws.stub("ec2")
    ec2.add_response("describe_instances", {"Reservations": [{"Instances": [
        {"InstanceId": i, "InstanceType": "m5.large", "StateTransitionReason": "User initiated (2020-01-01 10:00:00 GMT)",
         "BlockDeviceMappings": [{"DeviceName": "/dev/sdf", "Ebs": {"VolumeId": "vol-ma"}}]} for i in ("i-1", "i-2")]}]})
    ec2.add_response("describe_volumes", {"Volumes": [vol]})
    ec2.add_response("describe_volumes", {"Volumes": [vol]})
    with aws:
        findings = check_stopped_instances(session=aws.session, region=aws.region)
    price = round(ebs_volume_monthly(vol), 2)
    assert [f.details["priced_volumes"] for f in findings] == [{"vol-ma": ebs_volume_monthly(vol)}] * 2
    assert all("shared_volumes" not in f.details for f in findings)
    assert round(total_savings_of(f.to_dict() for f in findings), 2) == price


def test_a_running_partner_still_shares_the_volume_when_another_is_flagged():
    finding = _stopped(_volume("vol-x", {"InstanceId": "i-stopped"}, {"InstanceId": "i-running"}))
    assert finding.details["shared_volumes"] == {"vol-x": ["i-running"]}


def test_attachment_without_state_shares_the_volume():
    finding = _stopped({"VolumeId": "vol-y", "Size": 10, "VolumeType": "gp3", "State": "in-use",
                        "Attachments": [{"VolumeId": "vol-y", "InstanceId": "i-stopped"},
                                        {"VolumeId": "vol-y", "InstanceId": "i-other"}]})
    assert finding.details["shared_volumes"] == {"vol-y": ["i-other"]}


def test_global_check_counted_once_whatever_the_first_region(clean_registry):
    """Review: an IAM finding carries the profile's first region; two profiles
    of one account listing other regions first counted the user twice."""
    a = _item("alice", check="aws-iam-005", service="IAM", savings=10.0, region="us-east-1")
    b = _item("alice", check="aws-iam-005", service="IAM", savings=10.0, region="eu-west-1")
    # the real registry entry (review: a patched get_check hid that
    # region_scope lives in the entry's metadata). clean_registry empties the
    # registry and evicts the check modules, so this import always re-registers
    # aws-iam-005, whatever an earlier test left (lot 133: it skipped when
    # another test had cleared the registry).
    import kosty.providers.aws.services.iam.check_access_keys  # noqa: F401  (registers aws-iam-005)
    assert clean_registry.get_check("aws-iam-005")["metadata"].region_scope == "global"
    _, summary = _summary(p1=_result(a), p2=_result(b))
    assert (summary["total_issues"], summary["total_savings"]) == (1, 10.0)


def test_regional_check_in_two_regions_is_two_resources():
    _, summary = _summary(p1=_result(_item(region="us-east-1")), p2=_result(_item(region="eu-west-1")))
    assert summary["total_issues"] == 2


def test_no_overlap_keeps_the_cents_of_the_profile_lines():
    """Review: 10.004 + 20.004 shown as 10.00 + 20.00 must total 30.00."""
    _, summary = _summary(p1=_result(_item("i-1", savings=10.004), total_savings=10.0),
                          p2=_result(_item("i-2", account="999999999999", savings=20.004), total_savings=20.0))
    assert summary["total_savings"] == 30.0


def test_magicmock_reporter_keeps_its_totals():
    _, summary = _summary(p1={"status": "success", "reporter": MagicMock(), "errors": [], "timestamp": "t",
                              "total_issues": 3, "total_savings": 12.5},
                          p2=_result(_item(account="999999999999")))
    assert (summary["total_issues"], summary["total_savings"]) == (4, 82.58)


def test_totals_note_only_with_several_profiles(capsys):
    runner, _ = _summary(only=_result(_item()))
    runner.print_summary()
    assert mpr.TOTALS_NOTE not in capsys.readouterr().out


def test_a_failing_page_keeps_the_instances_already_read():
    """Review: a describe_instances error on page 2 lost page 1's findings."""
    from kosty.providers.aws.error_utils import collect_contained_errors
    from kosty.providers.aws.services.ec2.check_stopped_instances import check_stopped_instances
    aws = StubbedAWS()
    ec2 = aws.stub("ec2")
    ec2.add_response("describe_instances", {"NextToken": "p2", "Reservations": [{"Instances": [
        {"InstanceId": "i-1", "InstanceType": "m5.large", "StateTransitionReason": "User initiated (2020-01-01 10:00:00 GMT)",
         "BlockDeviceMappings": []}]}]})
    ec2.add_client_error("describe_instances", "RequestLimitExceeded")
    with aws:
        with collect_contained_errors("aws-ec2-001", aws.region) as errors:
            findings = check_stopped_instances(session=aws.session, region=aws.region)
    assert [f.resource_id for f in findings] == ["i-1"] and errors.messages


def test_overlap_with_a_profile_without_reporter():
    """Review survivor: a profile without reporter adds its totals next to a deduplicated overlap."""
    _, summary = _summary(p1=_result(_item()), p2=_result(_item()),
                          p3={"status": "success", "reporter": None, "errors": [], "timestamp": "t",
                              "total_issues": 2, "total_savings": 5.0})
    assert (summary["total_issues"], summary["total_savings"]) == (3, 75.08)
