"""Regression tests (lot 10a): remaining false positives.

Offline: botocore Stubber via tests.aws_stubs.StubbedAWS.
"""

import json
from datetime import datetime, timedelta, timezone

import pytest
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS

NOW = datetime.now(timezone.utc)
OLD = NOW - timedelta(days=400)
LB_ARN = f"arn:aws:elasticloadbalancing:us-east-1:{ACCOUNT_ID}:loadbalancer/app/web/abc"


def _lb(lb_type="application", name="web"):
    prefix = {"application": "app", "network": "net", "gateway": "gwy"}[lb_type]
    return {"LoadBalancerName": name, "Type": lb_type,
            "LoadBalancerArn": f"arn:aws:elasticloadbalancing:us-east-1:{ACCOUNT_ID}:loadbalancer/{prefix}/{name}/abc"}


def test_lambda_targets_with_health_checks_disabled_are_in_use():
    """Bug: Lambda targets (health checks disabled by default, state 'unavailable')
    made the LB 'No healthy targets' HIGH with $16.43 savings."""
    from kosty.providers.aws.services.lb.check_load_balancers import check_no_healthy_targets
    aws = StubbedAWS()
    elb = aws.stub("elbv2")
    lb = _lb()
    tg = f"arn:aws:elasticloadbalancing:us-east-1:{ACCOUNT_ID}:targetgroup/fn/1"
    elb.add_response("describe_load_balancers", {"LoadBalancers": [lb]})
    elb.add_response("describe_target_groups", {"TargetGroups": [{"TargetGroupArn": tg}]},
                     {"LoadBalancerArn": lb["LoadBalancerArn"]})
    elb.add_response("describe_target_health", {"TargetHealthDescriptions": [{
        "Target": {"Id": "arn:aws:lambda:us-east-1:1:function:f"},
        "TargetHealth": {"State": "unavailable", "Reason": "Target.HealthCheckDisabled"}}]},
        {"TargetGroupArn": tg})
    with aws:
        assert check_no_healthy_targets(session=aws.session, region=aws.region) == []


def test_redirect_only_alb_is_not_dead():
    from kosty.providers.aws.services.lb.check_load_balancers import check_no_healthy_targets
    aws = StubbedAWS()
    elb = aws.stub("elbv2")
    lb = _lb()
    elb.add_response("describe_load_balancers", {"LoadBalancers": [lb]})
    elb.add_response("describe_target_groups", {"TargetGroups": []}, {"LoadBalancerArn": lb["LoadBalancerArn"]})
    elb.add_response("describe_listeners", {"Listeners": [{"Port": 80, "DefaultActions": [
        {"Type": "redirect", "RedirectConfig": {"StatusCode": "HTTP_301"}}]}]},
        {"LoadBalancerArn": lb["LoadBalancerArn"]})
    with aws:
        assert check_no_healthy_targets(session=aws.session, region=aws.region) == []


@pytest.mark.parametrize("policy,flagged", [
    ("TLS_1_0", True), ("TLS_1_2", False), ("SecurityPolicy_TLS13_1_3_2025_09", False),
    ("SecurityPolicy_TLS12_2018_EDGE", False)])
def test_apigateway_custom_domain_tls(policy, flagged):
    """Bug: every policy other than the literal 'TLS_1_2' was flagged, incl. TLS 1.3."""
    from kosty.providers.aws.services.apigateway.check_custom_domain_no_tls12 import check_custom_domain_no_tls12
    aws = StubbedAWS()
    aws.stub("apigateway").add_response("get_domain_names", {"items": [
        {"domainName": "api.example.com", "securityPolicy": policy}]})
    with aws:
        assert bool(check_custom_domain_no_tls12(session=aws.session, region=aws.region)) is flagged


ALL_USERS = "http://acs.amazonaws.com/groups/global/AllUsers"


def test_public_acl_neutralised_by_block_public_access_is_not_reported():
    """Bug: s3-004/005 ignored IgnorePublicAcls (fixed only in public exposure)."""
    from kosty.providers.aws.services.s3.check_public_read import check_public_read
    aws = StubbedAWS()
    aws.stub("s3control").add_client_error("get_public_access_block", "NoSuchPublicAccessBlockConfiguration",
                                           expected_params={"AccountId": ACCOUNT_ID})
    s3 = aws.stub("s3")
    s3.add_response("list_buckets", {"Buckets": [{"Name": "b1", "CreationDate": NOW}]})
    s3.add_response("get_public_access_block", {"PublicAccessBlockConfiguration": {"IgnorePublicAcls": True}},
                    {"Bucket": "b1"})
    with aws:
        assert check_public_read(session=aws.session, region=aws.region) == []


def test_account_wide_restrict_public_buckets_silences_wildcard_policy():
    from kosty.providers.aws.services.s3.check_wildcard_policy import check_wildcard_policy
    aws = StubbedAWS()
    aws.stub("s3control").add_response("get_public_access_block", {"PublicAccessBlockConfiguration": {
        "RestrictPublicBuckets": True}}, {"AccountId": ACCOUNT_ID})
    aws.stub("s3").add_response("list_buckets", {"Buckets": [{"Name": "b1", "CreationDate": NOW}]})
    with aws:
        assert check_wildcard_policy(session=aws.session, region=aws.region) == []


def test_new_role_is_not_unused():
    """Bug: a role created an hour ago (never used yet) was 'Unused role (30+ days)'."""
    from kosty.providers.aws.services.iam.check_unused_roles import check_unused_roles
    aws = StubbedAWS()
    iam = aws.stub("iam")
    role = {"Path": "/", "RoleName": "fresh", "RoleId": "AROAFRESHFRESHFRESH1",
            "Arn": f"arn:aws:iam::{ACCOUNT_ID}:role/fresh", "CreateDate": NOW - timedelta(hours=1)}
    iam.add_response("list_roles", {"Roles": [role]})
    iam.add_response("get_role", {"Role": dict(role, RoleLastUsed={})}, {"RoleName": "fresh"})
    with aws:
        assert check_unused_roles(session=aws.session, region=aws.region) == []


def _db(**extra):
    return {"DBInstanceIdentifier": "db1", "DBInstanceArn": f"arn:aws:rds:us-east-1:{ACCOUNT_ID}:db:db1",
            "Engine": "mysql", "DBInstanceStatus": "available", **extra}


def test_read_replica_without_backups_is_not_flagged():
    from kosty.providers.aws.services.rds.check_disabled_backups import check_disabled_backups
    aws = StubbedAWS()
    aws.stub("rds").add_response("describe_db_instances", {"DBInstances": [
        _db(BackupRetentionPeriod=0, ReadReplicaSourceDBInstanceIdentifier="primary")]})
    with aws:
        assert check_disabled_backups(session=aws.session, region=aws.region) == []


def test_serverless_instances_are_not_idle_or_oversized():
    from kosty.providers.aws.services.rds.check_idle_instances import check_idle_instances
    aws = StubbedAWS()
    aws.stub("rds").add_response("describe_db_instances", {"DBInstances": [_db(DBInstanceClass="db.serverless")]})
    aws.stub("cloudwatch")
    with aws:
        assert check_idle_instances(session=aws.session, region=aws.region) == []


def _trust_role(principal, condition):
    stmt = {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole", "Condition": condition}
    return {"Path": "/", "RoleName": "shared", "RoleId": "AROASHAREDSHAREDSHA1",
            "Arn": f"arn:aws:iam::{ACCOUNT_ID}:role/shared", "CreateDate": OLD,
            "AssumeRolePolicyDocument": json.dumps({"Statement": [stmt]})}


def test_cross_account_within_the_organization_is_not_confused_deputy():
    from kosty.providers.aws.services.iam.check_cross_account_no_external_id import \
        check_cross_account_no_external_id
    aws = StubbedAWS()
    aws.stub("iam").add_response("list_roles", {"Roles": [_trust_role(
        {"AWS": "arn:aws:iam::111122223333:root"}, {"StringEquals": {"aws:PrincipalOrgID": "o-abc"}})]})
    with aws:
        assert check_cross_account_no_external_id(session=aws.session, region=aws.region) == []


def test_cloudfront_bypass_accepts_vpce_restriction():
    from kosty.providers.aws.services.apigateway.check_cloudfront_bypass import check_cloudfront_bypass
    aws = StubbedAWS()
    aws.stub("cloudfront").add_response("list_distributions", {"DistributionList": {
        "Marker": "", "MaxItems": 100, "IsTruncated": False, "Quantity": 1, "Items": [_dist("a1b2c3")]}})
    policy = {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "execute-api:Invoke",
                             "Resource": "*", "Condition": {"StringEquals": {"aws:SourceVpce": "vpce-1"}}}]}
    aws.stub("apigateway").add_response("get_rest_apis", {"items": [
        {"id": "a1b2c3", "name": "api", "policy": json.dumps(policy)}]})
    with aws:
        assert check_cloudfront_bypass(session=aws.session, region=aws.region) == []


def _dist(api_id):
    return {"Id": "D1", "ARN": "arn:aws:cloudfront::1:distribution/D1", "Status": "Deployed",
            "LastModifiedTime": NOW, "DomainName": "d1.cloudfront.net", "Aliases": {"Quantity": 0},
            "Origins": {"Quantity": 1, "Items": [{"Id": "o", "DomainName": f"{api_id}.execute-api.us-east-1.amazonaws.com"}]},
            "DefaultCacheBehavior": {"TargetOriginId": "o", "ViewerProtocolPolicy": "https-only"},
            "CacheBehaviors": {"Quantity": 0}, "CustomErrorResponses": {"Quantity": 0}, "Comment": "",
            "PriceClass": "PriceClass_All", "Enabled": True, "ViewerCertificate": {},
            "Restrictions": {"GeoRestriction": {"RestrictionType": "none", "Quantity": 0}},
            "WebACLId": "", "HttpVersion": "http2", "IsIPV6Enabled": True, "Staging": False}


def test_read_only_wildcard_resource_is_low_not_high():
    """Bug: any Resource:* was HIGH 'Privilege escalation risk', incl. ec2:Describe*."""
    from kosty.providers.aws.services.iam.check_wildcard_policies import _wildcard_level
    assert _wildcard_level({"Statement": [{"Effect": "Allow", "Action": ["ec2:Describe*", "s3:ListAllMyBuckets"],
                                           "Resource": "*"}]}) == "low"
    assert _wildcard_level({"Statement": [{"Effect": "Allow", "Action": "iam:CreateUser", "Resource": "*"}]}) == "high"
    # one bucket: every S3 action, on named resources only (3.12.0)
    assert _wildcard_level({"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "arn:aws:s3:::b"}]}) == "medium"
    assert _wildcard_level({"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}) == "high"
    assert _wildcard_level({"Statement": [{"Effect": "Allow", "Action": "s3:GetObject",
                                           "Resource": "arn:aws:s3:::b/*"}]}) is None


def test_imds_disabled_is_not_imdsv1():
    from kosty.providers.aws.services.ec2.check_security import check_imdsv1
    aws = StubbedAWS()
    aws.stub("ec2").add_response("describe_instances", {"Reservations": [{"Instances": [{
        "InstanceId": "i-1", "InstanceType": "t3.micro",
        "MetadataOptions": {"HttpTokens": "optional", "HttpEndpoint": "disabled"}}]}]},
        {"Filters": [{"Name": "instance-state-name", "Values": ["pending", "running", "stopping", "stopped"]}]})
    with aws:
        assert check_imdsv1(session=aws.session, region=aws.region) == []


def test_gateway_lb_and_nlb_without_tls_have_no_access_log_finding():
    """Bug: GWLBs (no access-log attribute) and NLBs without a TLS listener were
    'Access logs not enabled'."""
    from kosty.providers.aws.services.lb.check_lb_advanced import check_no_access_logs
    aws = StubbedAWS()
    elb = aws.stub("elbv2")
    nlb = _lb("network", "tcp")
    elb.add_response("describe_load_balancers", {"LoadBalancers": [_lb("gateway", "gw"), nlb]})
    elb.add_response("describe_listeners", {"Listeners": [{"Protocol": "TCP", "Port": 443}]},
                     {"LoadBalancerArn": nlb["LoadBalancerArn"]})
    aws.no_classic_load_balancers()
    with aws:
        assert check_no_access_logs(session=aws.session, region=aws.region) == []


def test_delegation_only_zone_is_in_use():
    from kosty.providers.aws.services.route53.check_unused_hosted_zones import check_unused_hosted_zones
    aws = StubbedAWS()
    r53 = aws.stub("route53")
    r53.add_response("list_hosted_zones", {"HostedZones": [{"Id": "/hostedzone/Z1", "Name": "example.com.",
                                                            "CallerReference": "c"}],
                                           "IsTruncated": False, "Marker": "", "MaxItems": "100"})
    r53.add_response("list_resource_record_sets", {"ResourceRecordSets": [
        {"Name": "example.com.", "Type": "NS"}, {"Name": "example.com.", "Type": "SOA"},
        {"Name": "dev.example.com.", "Type": "NS"}], "IsTruncated": False, "MaxItems": "10"},
        {"HostedZoneId": "/hostedzone/Z1", "MaxItems": "10"})
    with aws:
        assert check_unused_hosted_zones(session=aws.session, region=aws.region) == []


def test_exposure_nlb_has_no_waf_entry_and_tls_counts_as_https():
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    aws = StubbedAWS()
    nlb = dict(_lb("network", "tls"), Scheme="internet-facing", DNSName="x")
    elb = aws.stub("elbv2")
    elb.add_response("describe_load_balancers", {"LoadBalancers": [nlb]})
    elb.add_response("describe_listeners", {"Listeners": [{"Protocol": "TLS", "Port": 443}]},
                     {"LoadBalancerArn": nlb["LoadBalancerArn"]})
    aws.stub("wafv2").add_response("list_web_acls", {"WebACLs": []}, {"Scope": "REGIONAL"})
    aws.no_classic_load_balancers()
    with aws:
        result = PublicExposureService()._check_load_balancers(aws.session, aws.region)
    # lot 176: an NLB without security groups lets every client reach its listeners
    assert result[0]["Protections"] == ["HTTPS ✓", "SG unknown (no security group on the NLB: the targets' groups decide)"]


def test_recent_lambda_is_not_unused():
    from kosty.providers.aws.services.lambda_func.check_functions import check_unused_functions
    aws = StubbedAWS()
    aws.stub("lambda").add_response("list_functions", {"Functions": [{
        "FunctionName": "new", "FunctionArn": "arn:aws:lambda:us-east-1:1:function:new",
        "LastModified": (NOW - timedelta(days=1)).strftime('%Y-%m-%dT%H:%M:%S.000+0000')}]})
    aws.stub("cloudwatch")
    with aws:
        assert check_unused_functions(session=aws.session, region=aws.region) == []
