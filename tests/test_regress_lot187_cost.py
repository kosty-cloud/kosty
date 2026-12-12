"""Regression tests of lot 187 (audit 50, cost).

1. sg-003 (lot 185) took a security group for in use as soon as ANY other group's rules
   referenced it, even a group itself attached to nothing: the classic orphan pair (web's
   egress to db, db's ingress from web, neither attached to a network interface), which
   3.13.0 reported, was hidden, and so was any reference cycle among unused groups. A group
   is in use when it is attached to a network interface or referenced by a group in use
   (transitively); references from unused groups do not count, the risk names them (their
   rules must go before the group can be deleted).
2. rds-002 kept only the MultiAZCapable classes for an instance whose MultiAZ is true; if
   DescribeDBInstances reports MultiAZ for a Multi-AZ DB cluster's instance (rds-004 already
   guards that case), a cluster on a class offered for Multi-AZ DB clusters only (db.c6gd) was
   hidden. A cluster's instance moves to a class offered for Multi-AZ DB clusters
   (SupportsClusters), a Multi-AZ DB instance to one offered Multi-AZ (MultiAZCapable). The
   cluster finding priced and named the family's next size (downsize()) rather than the
   offered class checked for its instances.
3. (audit 50, security) sg-001 named the first rule open to the internet only: port 22 open
   by one rule and 3389 by another said "Port 22 open to 0.0.0.0/0". sg-002 called all
   traffic opened by two all-traffic rules (0.0.0.0/1 + 128.0.0.0/1, protocol -1) "All tcp
   ports".
"""
import importlib
from contextlib import ExitStack
from unittest.mock import MagicMock, patch

import pytest

from kosty.providers.aws.error_utils import collect_contained_errors
from kosty.providers.aws.services._pricing import HOURS_PER_MONTH, RDS_CLUSTER_HOURLY
from tests.aws_stubs import ACCOUNT_ID
from tests.test_regress_lot178_cost import _db
from tests.test_regress_lot185_cost import _pair, _sg003


# --------------------------------------------------------------------------
# 1. sg-003: a group referenced only by unused groups is unused too
# --------------------------------------------------------------------------

def _sg(group_id, ingress=(), egress=(), name=None, vpc="vpc-1"):
    return {"GroupId": group_id, "GroupName": name or group_id[3:], "VpcId": vpc,
            "IpPermissions": [_pair(g) for g in ingress], "IpPermissionsEgress": [_pair(g) for g in egress]}


def _reported(groups, attached=()):
    return {f.resource_id: f.risk for f in _sg003(groups, attached=attached)}


BASE_RISK = ("Not attached to any network interface nor referenced by a group in use: likely unused, adds"
             " confusion during audits (launch templates and launch configurations are not read: check them"
             " before deleting it)")


def _referenced_risk(ids):
    return BASE_RISK + f" (referenced by rules of unused groups: {ids}; remove those rules before deleting it)"


def test_auditor_repro_unattached_two_tier_pair():
    """web's egress to db, db's ingress from web, neither attached: both reported (3.13.0
    reported both; lot 185 neither)."""
    groups = [_sg("sg-web", egress=["sg-db"]), _sg("sg-db", ingress=["sg-web"])]
    assert _reported(groups) == {"sg-db": _referenced_risk("sg-web"), "sg-web": _referenced_risk("sg-db")}


def test_cycle_of_three_unused_groups_is_reported():
    groups = [_sg("sg-a", ingress=["sg-b"]), _sg("sg-b", egress=["sg-c"]), _sg("sg-c", ingress=["sg-a"])]
    assert _reported(groups) == {"sg-a": _referenced_risk("sg-c"), "sg-b": _referenced_risk("sg-a"),
                                 "sg-c": _referenced_risk("sg-b")}


def test_chain_of_unused_groups_is_reported():
    """Unused A references B, which nothing else references: B is unused too."""
    groups = [_sg("sg-a", ingress=["sg-b"]), _sg("sg-b")]
    assert _reported(groups) == {"sg-a": BASE_RISK, "sg-b": _referenced_risk("sg-a")}


def test_reference_from_an_attached_group_puts_it_in_use():
    groups = [_sg("sg-c", ingress=["sg-b"]), _sg("sg-b"), _sg("sg-a", ingress=["sg-b"])]
    assert _reported(groups, attached=["sg-c"]) == {"sg-a": BASE_RISK}


def test_in_use_is_transitive():
    """Attached C -> B -> D: D is in use through B; unused A -> E is not (E reported)."""
    groups = [_sg("sg-c", egress=["sg-b"]), _sg("sg-b", ingress=["sg-d"]), _sg("sg-d"),
              _sg("sg-a", ingress=["sg-e"]), _sg("sg-e")]
    assert _reported(groups, attached=["sg-c"]) == {"sg-a": BASE_RISK, "sg-e": _referenced_risk("sg-a")}


def test_cycle_reached_from_an_attached_group_is_in_use():
    groups = [_sg("sg-c", ingress=["sg-a"]), _sg("sg-a", ingress=["sg-b"]), _sg("sg-b", ingress=["sg-a"])]
    assert _reported(groups, attached=["sg-c"]) == {}


def test_self_reference():
    """A rule of a group on itself counts neither way."""
    groups = [_sg("sg-self", ingress=["sg-self"]), _sg("sg-used", ingress=["sg-used"])]
    assert _reported(groups, attached=["sg-used"]) == {"sg-self": BASE_RISK}


def test_cross_vpc_references():
    """A rule may reference a group of a peered VPC (or one behind a transit gateway) of the
    account: an attached group's reference puts it in use, an unused group's does not."""
    groups = [_sg("sg-x", ingress=["sg-y"], vpc="vpc-1"), _sg("sg-y", vpc="vpc-2"),
              _sg("sg-z", egress=["sg-w"], vpc="vpc-1"), _sg("sg-w", vpc="vpc-2")]
    assert _reported(groups, attached=["sg-x"]) == {"sg-w": _referenced_risk("sg-z"), "sg-z": BASE_RISK}


def test_default_groups():
    """Default groups are never reported (as before); an unattached default group's references
    do not put a group in use, an attached one's do."""
    groups = [_sg("sg-def1", ingress=["sg-def1", "sg-b"], name="default"), _sg("sg-b"),
              _sg("sg-def2", ingress=["sg-d"], name="default", vpc="vpc-2"), _sg("sg-d", vpc="vpc-2")]
    assert _reported(groups) == {"sg-b": _referenced_risk("sg-def1"), "sg-d": _referenced_risk("sg-def2")}
    assert _reported(groups, attached=["sg-def1"]) == {"sg-d": _referenced_risk("sg-def2")}


def test_reference_to_a_group_not_listed():
    """A rule naming another account's group (not in this listing) or a group without an id."""
    groups = [{"GroupId": "sg-a", "GroupName": "a", "IpPermissions": [
        {"IpProtocol": "tcp", "UserIdGroupPairs": [{"GroupId": "sg-other", "UserId": "999999999999"},
                                                   {"GroupName": "web"}]}]}]
    assert _reported(groups) == {"sg-a": BASE_RISK}
    assert _reported(groups, attached=["sg-a"]) == {}


def test_attached_group_referenced_by_unused_groups_is_not_reported():
    groups = [_sg("sg-a", ingress=["sg-b"]), _sg("sg-b", ingress=["sg-a"])]
    assert _reported(groups, attached=["sg-b"]) == {}


def test_many_referencing_groups_are_cut():
    groups = [_sg(f"sg-r{i}", ingress=["sg-t"]) for i in range(5)] + [_sg("sg-t")]
    reported = _reported(groups)
    assert reported["sg-t"] == _referenced_risk("sg-r0, sg-r1, sg-r2 and 2 more")
    groups = [_sg(f"sg-r{i}", ingress=["sg-t"]) for i in range(3)] + [_sg("sg-t")]
    assert _reported(groups)["sg-t"] == _referenced_risk("sg-r0, sg-r1, sg-r2")
    groups = [_sg(f"sg-r{i}", ingress=["sg-t"]) for i in range(4)] + [_sg("sg-t")]
    assert _reported(groups)["sg-t"] == _referenced_risk("sg-r0, sg-r1, sg-r2 and 1 more")


def test_groups_listed_out_of_order_and_eni_groups_unknown():
    """The closure does not depend on the listing order; an ENI's group missing from the
    listing (another account's) is ignored."""
    groups = [_sg("sg-d"), _sg("sg-b", ingress=["sg-d"]), _sg("sg-c", egress=["sg-b"])]
    assert _reported(groups, attached=["sg-c", "sg-elsewhere"]) == {}


# --------------------------------------------------------------------------
# 2. rds-002: a Multi-AZ DB cluster's instance and the classes offered for clusters
# --------------------------------------------------------------------------

def _rds002(dbs, options, cpu=0.5):
    """rds-002 on *dbs*; DescribeOrderableDBInstanceOptions answers *options*:
    [(class, MultiAZCapable, SupportsClusters)] (None: key absent)."""
    mod = importlib.import_module("kosty.providers.aws.services.rds.check_oversized_instances")

    def paginate(**kw):
        rows = []
        for klass, multi_az, clusters in options:
            row = {"DBInstanceClass": klass, "Engine": kw["Engine"]}
            if multi_az is not None:
                row["MultiAZCapable"] = multi_az
            if clusters is not None:
                row["SupportsClusters"] = clusters
            rows.append(row)
        return iter([{"OrderableDBInstanceOptions": rows}])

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
    assert errors.messages == []
    return findings


def _members(klass, n=3, engine="postgres", **extra):
    return [_db(engine, klass, DBInstanceIdentifier=f"mc-{i}", DBClusterIdentifier="mc",
                DBInstanceArn=f"arn:aws:rds:us-east-1:{ACCOUNT_ID}:db:mc-{i}", **extra) for i in range(n)]


def _family(family, sizes, multi_az=True, clusters=True):
    return [(f"db.{family}.{size}", multi_az, clusters) for size in sizes]


C6GD = _family("c6gd", ["medium", "large", "xlarge", "2xlarge", "4xlarge", "8xlarge"], multi_az=False)


def _cluster_saving(klass, target):
    return round((RDS_CLUSTER_HOURLY[klass] - RDS_CLUSTER_HOURLY[target]) * HOURS_PER_MONTH, 2)


@pytest.mark.parametrize("multi_az", [True, False])
def test_cluster_on_a_cluster_only_class_is_reported(multi_az):
    """db.c6gd is offered for Multi-AZ DB clusters only (MultiAZCapable false): a cluster's
    instance reported with MultiAZ is not held to the Multi-AZ instance deployment's classes."""
    [finding] = _rds002(_members("db.c6gd.4xlarge", MultiAZ=multi_az), C6GD)
    assert finding.resource_id == "mc"
    assert finding.risk == ("Low CPU — modify the DB cluster's instance class to db.c6gd.2xlarge"
                            " (its instances cannot be modified alone)")
    assert finding.monthly_savings == _cluster_saving("db.c6gd.4xlarge", "db.c6gd.2xlarge") == 1392.84


def test_cluster_on_its_smallest_cluster_class_is_not_reported():
    assert _rds002(_members("db.c6gd.medium", MultiAZ=True), C6GD) == []


def test_multi_az_instance_still_needs_a_multi_az_class():
    """A Multi-AZ DB instance deployment (no DB cluster): MultiAZCapable, not SupportsClusters."""
    options = [("db.r5.large", True, False), ("db.r5.xlarge", True, False), ("db.r5.2xlarge", False, True)]
    [finding] = _rds002([_db("postgres", "db.r5.4xlarge", MultiAZ=True)], options)
    assert finding.risk.startswith("Low CPU — downsize to db.r5.xlarge (Multi-AZ: both instances)")
    [finding] = _rds002([_db("postgres", "db.r5.4xlarge")], options)
    assert finding.risk.startswith("Low CPU — downsize to db.r5.2xlarge")


def test_aurora_instance_keeps_the_multi_az_filter():
    """An Aurora instance (DBClusterIdentifier set, but not a Multi-AZ DB cluster's) is judged
    alone, as before."""
    options = [("db.r6g.large", True, True), ("db.r6g.xlarge", True, True), ("db.r6g.2xlarge", False, True)]
    [finding] = _rds002(_members("db.r6g.4xlarge", n=1, engine="aurora-postgresql", MultiAZ=True), options)
    assert finding.resource_id == "mc-0"
    assert finding.risk.startswith("Low CPU — downsize to db.r6g.xlarge (Multi-AZ: both instances)")


@pytest.mark.parametrize("multi_az", [True, False])
def test_cluster_moves_to_a_class_offered_for_clusters(multi_az):
    """SupportsClusters: a class not offered for Multi-AZ DB clusters is no target."""
    options = (_family("r6gd", ["large", "xlarge", "4xlarge"])
               + [("db.r6gd.2xlarge", True, False)])
    [finding] = _rds002(_members("db.r6gd.4xlarge", MultiAZ=multi_az), options)
    assert finding.risk == ("Low CPU — modify the DB cluster's instance class to db.r6gd.xlarge"
                            " (its instances cannot be modified alone) (the next smaller class postgres offers"
                            " for Multi-AZ DB clusters)")
    assert finding.monthly_savings == _cluster_saving("db.r6gd.4xlarge", "db.r6gd.xlarge")


def test_cluster_class_offered_for_clusters_on_one_row_is_enough():
    """One row per storage type: a class is offered for clusters when any row says so."""
    options = _family("r6gd", ["large", "xlarge", "4xlarge"]) + [("db.r6gd.2xlarge", True, True),
                                                                  ("db.r6gd.2xlarge", True, False)]
    [finding] = _rds002(_members("db.r6gd.4xlarge"), options)
    assert "instance class to db.r6gd.2xlarge (its" in finding.risk
    options = _family("r6gd", ["large", "xlarge", "4xlarge"]) + [("db.r6gd.2xlarge", True, False),
                                                                  ("db.r6gd.2xlarge", True, True)]
    [finding] = _rds002(_members("db.r6gd.4xlarge"), options)
    assert "instance class to db.r6gd.2xlarge (its" in finding.risk


def test_option_without_supports_clusters_counts_as_offered():
    options = _family("r6gd", ["large", "xlarge", "2xlarge", "4xlarge"], clusters=None)
    [finding] = _rds002(_members("db.r6gd.4xlarge"), options)
    assert finding.risk == ("Low CPU — modify the DB cluster's instance class to db.r6gd.2xlarge"
                            " (its instances cannot be modified alone)")


def test_cluster_finding_names_and_prices_the_offered_class():
    """The orderable classes skip 2xlarge: the cluster moves to xlarge, priced as such (before:
    "db.r6gd.2xlarge" and its saving, the family's next size from downsize())."""
    options = _family("r6gd", ["large", "xlarge", "4xlarge"])
    [finding] = _rds002(_members("db.r6gd.4xlarge"), options)
    assert "instance class to db.r6gd.xlarge (its" in finding.risk
    assert finding.monthly_savings == _cluster_saving("db.r6gd.4xlarge", "db.r6gd.xlarge") == 3163.82
    assert sum(finding.details["priced_instances"].values()) == pytest.approx(3163.82)


def test_cluster_without_a_cluster_price_sums_its_instances():
    """A class missing from the cluster prices: the instances' savings, to the offered class."""
    assert "db.r6i.4xlarge" not in RDS_CLUSTER_HOURLY
    options = _family("r6i", ["large", "xlarge", "4xlarge"])
    [finding] = _rds002(_members("db.r6i.4xlarge"), options)
    assert "instance class to db.r6i.xlarge (its" in finding.risk
    [single] = _rds002([_db("postgres", "db.r6i.4xlarge")], options)
    assert finding.monthly_savings == round(3 * single.monthly_savings, 2) > 0


def test_cluster_with_a_busy_member_is_not_reported():
    options = _family("r6gd", ["large", "xlarge", "2xlarge", "4xlarge"])
    assert _rds002(_members("db.r6gd.4xlarge"), options, cpu=30.0) == []


def test_referencing_groups_are_named_in_order():
    groups = [_sg("sg-r2", ingress=["sg-t"]), _sg("sg-r0", ingress=["sg-t"]), _sg("sg-t"),
              _sg("sg-r1", egress=["sg-t"])]
    assert _reported(groups)["sg-t"] == _referenced_risk("sg-r0, sg-r1, sg-r2")


# --------------------------------------------------------------------------
# 3. sg-001: every admin port open; sg-002: all traffic through two rules
# --------------------------------------------------------------------------

from tests.aws_stubs import StubbedAWS   # noqa: E402
from tests.test_regress_lot144_security import HIGH, HIGH6, LOW, LOW6, _group, _rule   # noqa: E402


def _issues(check_name, *groups):
    from kosty.providers.aws.services.sg import check_security_groups as mod
    aws = StubbedAWS()
    aws.stub("ec2").add_response("describe_security_groups", {"SecurityGroups": list(groups)}, {})
    with aws, collect_contained_errors(check_name, aws.region) as errors:
        findings = getattr(mod, check_name)(session=aws.session, region=aws.region)
    assert errors.messages == []
    return [(f.resource_id, f.issue) for f in findings]


def test_auditor_repro_sg_001_second_rule_named():
    """22 by one rule, 3389 by another (before: "Port 22 open to 0.0.0.0/0")."""
    group = _group("sg-1", _rule(22, "0.0.0.0/0"), _rule(3389, "0.0.0.0/0"))
    assert _issues("check_ssh_rdp_open", group) == [("sg-1", "Port 22/3389 open to 0.0.0.0/0")]


@pytest.mark.parametrize("rules,issue", [
    # one rule, both ports, as before
    ([_rule(0, "0.0.0.0/0", "::/0", protocol="-1")], "Port 22/3389 open to 0.0.0.0/0 and ::/0"),
    ([_rule(22, "0.0.0.0/0")], "Port 22 open to 0.0.0.0/0"),
    ([_rule(3389, "::/0")], "Port 3389 open to ::/0"),
    # different sources per port, in port order whatever the rules' order
    ([_rule(3389, "::/0"), _rule(22, "0.0.0.0/0")], "Port 22 open to 0.0.0.0/0, port 3389 open to ::/0"),
    ([_rule(3389, "0.0.0.0/0"), _rule(22, "::/0")], "Port 22 open to ::/0, port 3389 open to 0.0.0.0/0"),
    # each family by its own rule: the sources of every rule
    ([_rule(22, "0.0.0.0/0"), _rule(22, "::/0"), _rule(22, "::/0")], "Port 22 open to 0.0.0.0/0 and ::/0"),
    # 22 by one rule, 3389 only by two rules together
    ([_rule(22, "0.0.0.0/0"), _rule(3389, LOW), _rule(3389, HIGH)],
     "Port 22 open to 0.0.0.0/0, port 3389 open to 0.0.0.0/0 (several rules together)"),
    # 22: IPv4 by a rule alone, IPv6 only by two halves
    ([_rule(22, "0.0.0.0/0", LOW6), _rule(22, HIGH6)], "Port 22 open to 0.0.0.0/0 and ::/0 (several rules together)"),
    # 3389 by a rule alone that does not cover 22 alone, 22 by halves
    ([_rule(22, LOW), _rule(22, HIGH), _rule(3389, "0.0.0.0/0")],
     "Port 22 open to 0.0.0.0/0 (several rules together), port 3389 open to 0.0.0.0/0"),
    # only together, as lot 144 had it
    ([_rule(22, LOW), _rule(0, HIGH, to_port=65535)], "Port 22 open to 0.0.0.0/0 (several rules together)"),
    # a world-open rule on another port: not an admin port; halves of different ports: nothing
    ([_rule(443, "0.0.0.0/0"), _rule(22, "10.0.0.0/8")], None),
    ([_rule(22, LOW), _rule(3389, HIGH)], None),
    # UDP on 22 is not SSH
    ([_rule(22, "0.0.0.0/0", protocol="udp")], None),
])
def test_sg_001_every_open_admin_port(rules, issue):
    assert _issues("check_ssh_rdp_open", _group("sg-1", *rules)) == ([("sg-1", issue)] if issue else [])


def test_auditor_repro_sg_002_all_traffic_halves():
    """-1 on 0.0.0.0/1 + 128.0.0.0/1 opens every protocol (before: "All tcp ports")."""
    group = _group("sg-1", _rule(0, LOW, protocol="-1"), _rule(0, HIGH, protocol="-1"))
    assert _issues("check_all_ports_open", group) == [("sg-1", "All traffic open to 0.0.0.0/0 (several rules together)")]


@pytest.mark.parametrize("rules,issue", [
    ([_rule(0, LOW6, protocol="-1"), _rule(0, HIGH6, protocol="-1")], "All traffic open to ::/0 (several rules together)"),
    ([_rule(0, LOW, LOW6, protocol="-1"), _rule(0, HIGH, HIGH6, protocol="-1")],
     "All traffic open to 0.0.0.0/0 and ::/0 (several rules together)"),
    ([_rule(0, LOW, protocol="all"), _rule(0, HIGH, protocol="-1")], "All traffic open to 0.0.0.0/0 (several rules together)"),
    # all traffic on one half, every tcp port on the other: tcp only
    ([_rule(0, LOW, protocol="-1"), _rule(0, HIGH, to_port=65535)], "All tcp ports open to 0.0.0.0/0 (several rules together)"),
    ([_rule(0, LOW, protocol="-1"), _rule(0, HIGH, protocol="udp", to_port=65535)],
     "All udp ports open to 0.0.0.0/0 (several rules together)"),
    # every tcp port by halves, no all-traffic rule
    ([_rule(0, LOW, to_port=65535), _rule(0, HIGH, to_port=65535)], "All tcp ports open to 0.0.0.0/0 (several rules together)"),
    # halves of different families: nothing
    ([_rule(0, LOW, protocol="-1"), _rule(0, HIGH6, protocol="-1")], None),
    # one all-traffic rule alone: as before
    ([_rule(0, "0.0.0.0/0", protocol="-1")], "All traffic open to 0.0.0.0/0"),
    # every family fully open is named, with its own wording (review of round 2: the -1
    # halves' family alone was named)
    ([_rule(0, LOW, protocol="-1"), _rule(0, HIGH, protocol="-1"), _rule(0, LOW6, to_port=65535),
      _rule(0, HIGH6, to_port=65535)],
     "All traffic open to 0.0.0.0/0, all tcp ports open to ::/0 (several rules together)"),
    ([_rule(0, LOW6, protocol="-1"), _rule(0, HIGH6, protocol="-1"), _rule(0, LOW, to_port=65535),
      _rule(0, HIGH, to_port=65535)],
     "All traffic open to ::/0, all tcp ports open to 0.0.0.0/0 (several rules together)"),
    ([_rule(0, LOW, protocol="-1"), _rule(0, HIGH, protocol="-1"), _rule(0, LOW6, protocol="udp", to_port=65535),
      _rule(0, HIGH6, protocol="udp", to_port=65535)],
     "All traffic open to 0.0.0.0/0, all udp ports open to ::/0 (several rules together)"),
    ([_rule(0, LOW, to_port=65535), _rule(0, HIGH, to_port=65535), _rule(0, LOW6, protocol="udp", to_port=65535),
      _rule(0, HIGH6, protocol="udp", to_port=65535)],
     "All tcp ports open to 0.0.0.0/0, all udp ports open to ::/0 (several rules together)"),
    ([_rule(0, LOW, LOW6, to_port=65535), _rule(0, HIGH, HIGH6, to_port=65535)],
     "All tcp ports open to 0.0.0.0/0 and ::/0 (several rules together)"),
    # tcp and udp both open to one family: tcp named, as before
    ([_rule(0, LOW, to_port=65535), _rule(0, HIGH, to_port=65535), _rule(0, LOW, protocol="udp", to_port=65535),
      _rule(0, HIGH, protocol="udp", to_port=65535)],
     "All tcp ports open to 0.0.0.0/0 (several rules together)"),
    # all traffic to IPv4 halves, IPv6 tcp only half open: IPv4 only
    ([_rule(0, LOW, protocol="-1"), _rule(0, HIGH, protocol="-1"), _rule(0, LOW6, to_port=65535)],
     "All traffic open to 0.0.0.0/0 (several rules together)"),
])
def test_sg_002_all_traffic_together(rules, issue):
    assert _issues("check_all_ports_open", _group("sg-1", *rules)) == ([("sg-1", issue)] if issue else [])
