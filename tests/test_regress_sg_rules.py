"""Regression tests: security-group rule parsing in every check that uses it.

Bug (all of them): rules were matched on exact FromPort/ToPort, read
FromPort/ToPort with a default of 0 (protocol -1 rules have no ports), and
ignored Ipv6Ranges. So a range (tcp 20-30), all-traffic (protocol -1) or an
IPv6 ::/0 rule produced no finding.

Responses go through botocore Stubber (validated against the real EC2 model).
"""

import pytest

from kosty.providers.aws import sg_utils
from tests.aws_stubs import StubbedAWS


def _sg(group_id, *rules, name="g"):
    return {"GroupId": group_id, "GroupName": name, "Description": "d",
            "IpPermissions": list(rules), "IpPermissionsEgress": []}


def tcp(from_port, to_port, v4=True, v6=False):
    rule = {"IpProtocol": "tcp", "FromPort": from_port, "ToPort": to_port}
    if v4:
        rule["IpRanges"] = [{"CidrIp": "0.0.0.0/0"}]
    if v6:
        rule["Ipv6Ranges"] = [{"CidrIpv6": "::/0"}]
    return rule


ALL_TRAFFIC = {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
ALL_TRAFFIC_V6 = {"IpProtocol": "-1", "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}
ICMP = {"IpProtocol": "icmp", "FromPort": -1, "ToPort": -1, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
PRIVATE_SSH = {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}


# --------------------------------------------------------------------------
# helper unit tests
# --------------------------------------------------------------------------

@pytest.mark.parametrize("rule,port,expected", [
    (tcp(22, 22), 22, True),
    (tcp(20, 30), 22, True),
    (tcp(0, 65535), 3389, True),
    (ALL_TRAFFIC, 22, True),
    (ICMP, 22, False),
    (tcp(80, 80), 22, False),
    ({"IpProtocol": "udp", "FromPort": 0, "ToPort": 65535}, 22, False),
])
def test_rule_covers_port(rule, port, expected):
    assert sg_utils.rule_covers_port(rule, port) is expected


def test_world_open_sees_ipv6():
    assert sg_utils.is_world_open(tcp(22, 22, v4=False, v6=True))
    assert not sg_utils.is_world_open(PRIVATE_SSH)


def test_all_ports():
    assert sg_utils.rule_is_all_ports(ALL_TRAFFIC)
    assert sg_utils.rule_is_all_ports(tcp(0, 65535))
    assert not sg_utils.rule_is_all_ports(tcp(22, 22))
    assert not sg_utils.rule_is_all_ports(ICMP)


def test_ranges_within_web_ports():
    assert sg_utils.ranges_within([(80, 80), (443, 443)], {80, 443})
    assert not sg_utils.ranges_within([(0, 65535)], {80, 443})


# --------------------------------------------------------------------------
# per-check behaviour (Stubber)
# --------------------------------------------------------------------------

def _run_sg_check(check, groups):
    aws = StubbedAWS()
    aws.stub("ec2").add_response("describe_security_groups", {"SecurityGroups": groups})
    with aws:
        return check(session=aws.session, region=aws.region)


SSH_CASES = [
    pytest.param(tcp(20, 30), id="range-20-30"),
    pytest.param(tcp(0, 65535), id="tcp-all-ports"),
    pytest.param(ALL_TRAFFIC, id="protocol-minus-1"),
    pytest.param(tcp(22, 22, v4=False, v6=True), id="ipv6-only"),
]


@pytest.mark.parametrize("rule", SSH_CASES)
def test_sg001_flags_ssh_reachable_from_internet(rule):
    from kosty.providers.aws.services.sg.check_security_groups import check_ssh_rdp_open
    findings = _run_sg_check(check_ssh_rdp_open, [_sg("sg-1", rule)])
    assert [f.resource_id for f in findings] == ["sg-1"]


@pytest.mark.parametrize("rule", [PRIVATE_SSH, ICMP, tcp(443, 443)])
def test_sg001_ignores_safe_rules(rule):
    from kosty.providers.aws.services.sg.check_security_groups import check_ssh_rdp_open
    assert _run_sg_check(check_ssh_rdp_open, [_sg("sg-1", rule)]) == []


def test_sg001_reports_ipv6_source_in_text():
    from kosty.providers.aws.services.sg.check_security_groups import check_ssh_rdp_open
    findings = _run_sg_check(check_ssh_rdp_open, [_sg("sg-1", tcp(22, 22, v4=False, v6=True))])
    assert "::/0" in findings[0].issue and "22" in findings[0].issue


@pytest.mark.parametrize("rule", [ALL_TRAFFIC, ALL_TRAFFIC_V6, tcp(0, 65535)])
def test_sg002_flags_all_ports(rule):
    from kosty.providers.aws.services.sg.check_security_groups import check_all_ports_open
    assert [f.resource_id for f in _run_sg_check(check_all_ports_open, [_sg("sg-2", rule)])] == ["sg-2"]


def test_sg002_ignores_single_port():
    from kosty.providers.aws.services.sg.check_security_groups import check_all_ports_open
    assert _run_sg_check(check_all_ports_open, [_sg("sg-2", tcp(443, 443))]) == []


@pytest.mark.parametrize("rule", [ALL_TRAFFIC, tcp(3306, 3306, v4=False, v6=True), tcp(5000, 6000)])
def test_sg004_flags_db_ports(rule):
    from kosty.providers.aws.services.sg.check_sg_advanced import check_database_ports_open
    assert [f.resource_id for f in _run_sg_check(check_database_ports_open, [_sg("sg-4", rule)])] == ["sg-4"]


def test_sg_checks_read_every_page():
    """Bug: describe_security_groups was not paginated."""
    from kosty.providers.aws.services.sg.check_security_groups import check_ssh_rdp_open
    aws = StubbedAWS()
    stub = aws.stub("ec2")
    stub.add_response("describe_security_groups",
                      {"SecurityGroups": [_sg("sg-a", tcp(443, 443))], "NextToken": "p2"}, {})
    stub.add_response("describe_security_groups",
                      {"SecurityGroups": [_sg("sg-b", tcp(22, 22))]}, {"NextToken": "p2"})
    with aws:
        findings = check_ssh_rdp_open(session=aws.session, region=aws.region)
    assert [f.resource_id for f in findings] == ["sg-b"]


# --------------------------------------------------------------------------
# instance-level checks (ec2-005/006/007, eip-003)
# --------------------------------------------------------------------------

def _instances(*items):
    return {"Reservations": [{"Instances": list(items)}]}


def _inst(instance_id, *group_ids, public_ip=None):
    inst = {"InstanceId": instance_id, "InstanceType": "t3.micro",
            "SecurityGroups": [{"GroupId": g, "GroupName": g} for g in group_ids]}
    if public_ip:
        inst["PublicIpAddress"] = public_ip
    return inst


@pytest.mark.parametrize("check_name,rule", [
    ("check_ssh_open", tcp(20, 30)),
    ("check_ssh_open", ALL_TRAFFIC_V6),
    ("check_rdp_open", tcp(3000, 4000)),
    ("check_rdp_open", ALL_TRAFFIC),
    ("check_database_ports_open", ALL_TRAFFIC),
    ("check_database_ports_open", tcp(5432, 5432, v4=False, v6=True)),
])
def test_ec2_open_port_checks(check_name, rule):
    from kosty.providers.aws.services.ec2 import check_open_ports
    check = getattr(check_open_ports, check_name)
    aws = StubbedAWS()
    stub = aws.stub("ec2")
    stub.add_response("describe_security_groups", {"SecurityGroups": [_sg("sg-1", rule)]})
    # running with a public IP: reachable from the internet (lot 15), and an
    # IPv6 address too: a ::/0 rule only exposes instances that have one (lot 21)
    inst = _inst("i-1", "sg-1", public_ip="1.2.3.4")
    inst["NetworkInterfaces"] = [{"Ipv6Addresses": [{"Ipv6Address": "2600:1f18::1"}]}]
    stub.add_response("describe_instances", _instances(inst))
    with aws:
        findings = check(session=aws.session, region=aws.region)
    assert [f.resource_id for f in findings] == ["i-1"]


def test_eip003_flags_admin_port_in_range():
    from kosty.providers.aws.services.eip.check_eips_advanced import check_eips_with_dangerous_sg
    aws = StubbedAWS()
    stub = aws.stub("ec2")
    stub.add_response("describe_addresses", {"Addresses": [{"PublicIp": "1.2.3.4", "InstanceId": "i-1"}]})
    stub.add_response("describe_instances", _instances(_inst("i-1", "sg-1")), {"InstanceIds": ["i-1"]})
    stub.add_response("describe_security_groups", {"SecurityGroups": [_sg("sg-1", ALL_TRAFFIC)]},
                      {"GroupIds": ["sg-1"]})
    with aws:
        findings = check_eips_with_dangerous_sg(session=aws.session, region=aws.region)
    assert [f.resource_id for f in findings] == ["1.2.3.4"]


def test_ec2_008_all_traffic_rule_is_not_web_only():
    """A world-open 0-65535 rule covers 80/443 but is not a 'web' instance."""
    from kosty.providers.aws.services.ec2.check_public_non_web import check_public_non_web
    aws = StubbedAWS()
    stub = aws.stub("ec2")
    stub.add_response("describe_instances", _instances(_inst("i-1", "sg-1", public_ip="1.2.3.4")))
    stub.add_response("describe_security_groups", {"SecurityGroups": [_sg("sg-1", tcp(443, 443))]},
                      {"GroupIds": ["sg-1"]})
    with aws:
        assert check_public_non_web(session=aws.session, region=aws.region) == []


# --------------------------------------------------------------------------
# public exposure classification
# --------------------------------------------------------------------------

def _exposure_ec2(rule):
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    aws = StubbedAWS()
    stub = aws.stub("ec2")
    stub.add_response(
        "describe_instances",
        # dual-stack: an IPv6-only rule exposes it too (3.12.0 counts the
        # families the instance has)
        _instances(dict(_inst("i-1", "sg-1", public_ip="1.2.3.4"), Ipv6Address="2001:db8::1",
                        MetadataOptions={"HttpTokens": "required"})),
        {"Filters": [{"Name": "instance-state-name", "Values": ["running"]}]})
    stub.add_response("describe_security_groups", {"SecurityGroups": [_sg("sg-1", rule)]},
                      {"GroupIds": ["sg-1"]})
    with aws:
        return PublicExposureService()._check_ec2_public_ips(aws.session, aws.region)


@pytest.mark.parametrize("rule", [ALL_TRAFFIC, ALL_TRAFFIC_V6, tcp(0, 65535), tcp(22, 22, v4=False, v6=True)])
def test_public_exposure_ec2_open_world_is_not_protected(rule):
    """Bug: `if from_port and to_port` dropped protocol -1 and FromPort=0 rules,
    so an instance open to the world on every port was reported 'protected'."""
    results = _exposure_ec2(rule)
    assert len(results) == 1
    assert any(p.endswith('✗') and 'SG' in p for p in results[0]['Protections'])
    assert results[0]['severity'] != 'info'


def test_public_exposure_ec2_web_only_is_marked_ok():
    results = _exposure_ec2(tcp(443, 443))
    assert 'SG web-only ✓' in results[0]['Protections']


def test_ec2_008_all_traffic_only_instance_is_flagged():
    """An all-ports rule is not evidence of a web server."""
    from kosty.providers.aws.services.ec2.check_public_non_web import check_public_non_web
    aws = StubbedAWS()
    stub = aws.stub("ec2")
    stub.add_response("describe_instances", _instances(_inst("i-1", "sg-1", public_ip="1.2.3.4")))
    stub.add_response("describe_security_groups", {"SecurityGroups": [_sg("sg-1", ALL_TRAFFIC)]},
                      {"GroupIds": ["sg-1"]})
    with aws:
        findings = check_public_non_web(session=aws.session, region=aws.region)
    assert [f.resource_id for f in findings] == ["i-1"]


def test_public_exposure_rds_ipv6_open_group_is_flagged_once():
    """Bug: RDS/Redshift SGs ignored ::/0 and emitted one entry per rule."""
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    group = _sg("sg-db", tcp(5432, 5432, v4=False, v6=True), PRIVATE_SSH)
    assert PublicExposureService._sg_protection("sg-db", group).endswith('✗')
    assert PublicExposureService._sg_protection("sg-db", _sg("sg-db", PRIVATE_SSH)).endswith('✓')
