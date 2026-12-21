"""Offline test: the documented minimum IAM policy covers every API the checks call.

Uses scripts/check_iam_policy.py, which reads the plugin sources with ast and
maps each boto3 call to its IAM action through the local botocore service
models. No AWS call, no network.
"""

import importlib.util
import os

import pytest

_SCRIPT = os.path.join(os.path.dirname(__file__), '..', 'scripts', 'check_iam_policy.py')


@pytest.fixture(scope="module")
def policy_check():
    spec = importlib.util.spec_from_file_location("check_iam_policy", _SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_documented_policy_covers_every_check_call(policy_check):
    """Fails when a check calls an API whose IAM action the documented policy lacks."""
    missing = policy_check.missing_actions()
    assert missing == {}, "\n".join(f"{a}  ({p[0]})" for a, p in missing.items())


def test_documented_policy_cannot_read_objects(policy_check):
    """The auditor policy must not grant s3:GetObject (bucket contents)."""
    documented = policy_check.documented_actions()
    assert not policy_check.is_covered("s3:GetObject", documented)


def test_scanner_finds_known_calls(policy_check):
    """Sanity: the scanner sees calls made through clients and paginators."""
    required = policy_check.required_actions()
    assert "ec2:DescribeVolumes" in required          # ec2.describe_volumes(...)
    assert "iam:ListRoles" in required                # iam.get_paginator('list_roles')
    assert "budgets:ViewBudget" in required           # budgets.describe_budgets(...)
    assert "s3:GetAccountPublicAccessBlock" in required  # s3control.get_public_access_block


def test_action_mapping_exceptions(policy_check):
    assert policy_check.iam_action("s3", "list_buckets") == "s3:ListAllMyBuckets"
    assert policy_check.iam_action("s3", "list_multipart_uploads") == "s3:ListBucketMultipartUploads"
    assert policy_check.iam_action("elbv2", "describe_load_balancers") == \
        "elasticloadbalancing:DescribeLoadBalancers"
    assert policy_check.iam_action("opensearch", "list_domain_names") == "es:ListDomainNames"
    assert policy_check.iam_action("apigateway", "get_rest_apis") == "apigateway:GET"


def test_is_covered_uses_iam_wildcards(policy_check):
    assert policy_check.is_covered("ec2:DescribeVolumes", ["ec2:Describe*"])
    assert policy_check.is_covered("EC2:describevolumes", ["ec2:Describe*"])
    assert not policy_check.is_covered("ec2:RunInstances", ["ec2:Describe*"])


def test_scanner_sees_calls_made_through_pagination_helpers(policy_check):
    """Regression: calls made through iter_items / iter_pages / iter_instances
    (kosty/providers/aws/pagination.py) must still be checked against the
    documented policy, or a new API call could slip through unnoticed."""
    required = policy_check.required_actions()
    assert "rds:DescribeDBInstances" in required       # iter_items(rds, 'describe_db_instances', ...)
    assert "cloudfront:ListDistributions" in required  # iter_pages(cf, 'list_distributions')
    assert "ec2:DescribeInstances" in required         # iter_instances(ec2)
    assert "rds:DescribeDBParameters" in required      # rds-016 parameter groups


def test_scanner_sees_calls_made_in_shared_helpers(policy_check):
    """Bug: only kosty/providers/aws/services/ was read, so calls made by shared
    helpers (cloudwatch_utils.metric_values -> GetMetricData, sg_utils ->
    DescribeSecurityGroups) escaped the check and the documented policy could
    lack them (every CloudWatch check AccessDenied).
    Expected: helpers under kosty/providers/aws/ are analysed too."""
    required = policy_check.required_actions()
    assert any(p.startswith("kosty/providers/aws/cloudwatch_utils.py")
               for p in required.get("cloudwatch:GetMetricData", []))
    assert any(p.startswith("kosty/providers/aws/sg_utils.py")
               for p in required.get("ec2:DescribeSecurityGroups", []))


def test_ambiguous_client_names_are_resolved_by_operation(policy_check):
    """Bug: a client variable used for two services (sm: sagemaker and
    secretsmanager) was skipped silently, so sagemaker:DescribeEndpointConfig
    (sagemaker/_endpoints.py) escaped the policy check."""
    required = policy_check.required_actions()
    assert any("sagemaker/_endpoints.py" in p for p in required.get("sagemaker:DescribeEndpointConfig", []))


def test_core_and_cli_calls_are_checked(policy_check):
    """The organization scan (ListAccounts, AssumeRole) and report saving
    (s3:PutObject) live in kosty/core and kosty/cli: analysed too."""
    required = policy_check.required_actions()
    assert "organizations:ListAccounts" in required
    assert "sts:AssumeRole" in required and "s3:PutObject" in required
    assert policy_check.missing_actions() == {}


def test_every_runtime_call_is_granted(policy_check):
    """Record the API calls every check really makes (contract harness, --deep)
    and require each IAM action in the documented policy: catches calls the
    static analysis cannot see (getattr, dynamic operation names)."""
    import os
    from kosty.core.engine import ScanEngine
    from kosty.core.loader import PluginLoader
    from kosty.core.registry import registry
    from tests.contract import FakeAWS, no_sleep
    root = os.path.join(os.path.dirname(__file__), '..', 'kosty', 'providers', 'aws', 'services')
    if len(registry.get_checks_by_provider('aws')) < 151:
        PluginLoader().load_directory(os.path.abspath(root))
    calls = set()
    for mode in ('one', 'many'):
        with no_sleep(), FakeAWS(mode, n=2, credentials=True) as aws:
            ScanEngine(max_workers=4).run(aws.session, ['us-east-1'], deep=True)
        calls.update(aws.calls)
    documented = policy_check.documented_actions()
    statements = policy_check.documented_statements()
    # each call's action plus the other services' actions it needs (lot 129:
    # wafv2:ListResourcesForWebACL -> appsync:ListResourcesForWebACL ...)
    needed = {a for s, op in calls for a in policy_check.actions_for_operation(s, op)}
    assert ("wafv2", "ListResourcesForWebACL") not in calls or "appsync:ListResourcesForWebACL" in needed
    missing = sorted(a for a in needed if not policy_check.is_covered(a, documented))
    # API Gateway: the request path must be a documented resource too
    missing += sorted({f"{policy_check.action_for_operation(s, op)} on {r}" for s, op in calls
                       for r in [policy_check.api_gateway_resource(s, op)]
                       if r and not policy_check.is_granted_on(policy_check.action_for_operation(s, op), r,
                                                               statements)})
    assert missing == []


@pytest.mark.parametrize("action", [
    "s3:GetObject", "secretsmanager:GetSecretValue", "kms:Decrypt", "ssm:GetParameter",
    "ssm:ListCommandInvocations", "lambda:GetFunction", "logs:GetLogEvents", "ec2:DescribeInstanceAttribute",
    "bedrock:GetAgentMemory", "bedrock:InvokeModel", "wafv2:GetSampledRequests", "cloudtrail:GetQueryResults",
    "dynamodb:GetItem", "dynamodb:Scan",
])
def test_documented_policy_reads_no_data(policy_check, action):
    """The auditor policy reads metadata only (3.10 removed the wildcards that
    also granted data reads: ec2:Describe*, bedrock:Get*, ssm:List* ...)."""
    assert not policy_check.is_covered(action, policy_check.documented_actions())
