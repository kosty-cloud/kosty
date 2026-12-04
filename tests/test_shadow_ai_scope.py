"""Offline test: aws-bedrock-004 reads IAM (global) and must report each role once.

The IAM client is a MagicMock returning the same role on every call, so a
check that runs once per region would report it once per region.
"""

import importlib
from unittest.mock import MagicMock

from kosty.core.engine import ScanEngine
from kosty.providers.aws import session_utils
from tests.aws_stubs import strict_clients

ACCOUNT_ID = "123456789012"


def _session():
    iam = MagicMock()
    paginator = MagicMock()
    paginator.paginate.return_value = [{"Roles": [{
        "RoleName": "data-science", "Arn": f"arn:aws:iam::{ACCOUNT_ID}:role/data-science",
    }]}]
    iam.get_paginator.return_value = paginator
    iam.list_attached_role_policies.return_value = {
        "AttachedPolicies": [{"PolicyName": "AmazonBedrockFullAccess",
                              "PolicyArn": "arn:aws:iam::aws:policy/AmazonBedrockFullAccess"}],
    }
    iam.list_role_tags.return_value = {"Tags": []}
    # Read by content since 3.13.0 (not by its name): AmazonBedrockFullAccess grants bedrock:*.
    iam.can_paginate.return_value = False
    iam.list_role_policies.return_value = {"PolicyNames": []}
    iam.get_policy.return_value = {"Policy": {"DefaultVersionId": "v1"}}
    iam.get_policy_version.return_value = {"PolicyVersion": {"Document": {
        "Statement": [{"Effect": "Allow", "Action": "bedrock:*", "Resource": "*"}]}}}
    sts = MagicMock()
    sts.get_caller_identity.return_value = {"Account": ACCOUNT_ID}
    clients = {"iam": iam, "sts": sts}
    session = MagicMock()
    session.client.side_effect = strict_clients(clients)
    return session


def test_shadow_ai_reports_each_role_once_across_regions(clean_registry):
    """A two-region scan returns the untagged AI role exactly once."""
    session_utils._cache.clear()
    importlib.import_module("kosty.providers.aws.services.bedrock.check_shadow_ai")

    result = ScanEngine(max_workers=2).run_service(
        _session(), ["us-east-1", "eu-west-1"], check_id="aws-bedrock-004")

    assert [f.resource_id for f in result.findings] == ["data-science"]
    assert result.errors == []
    assert clean_registry.get_check("aws-bedrock-004")["metadata"].region_scope == "global"
