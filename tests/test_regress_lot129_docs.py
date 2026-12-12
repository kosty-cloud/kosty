"""Regression tests for lot 129 (3.13.1): the WAF dependent IAM actions,
aws-waf-001 on a denied resource type, blind spots of
scripts/check_iam_policy.py and the documented kosty.yaml keys."""

import functools
import glob
import importlib.util
import os
import re
from unittest.mock import MagicMock, patch

import pytest
import yaml
from botocore.exceptions import ClientError

from tests.aws_stubs import ACCOUNT_ID

ROOT = os.path.join(os.path.dirname(__file__), '..')
_SCRIPT = os.path.join(ROOT, 'scripts', 'check_iam_policy.py')


@pytest.fixture(scope="module")
def policy_check():
    spec = importlib.util.spec_from_file_location("check_iam_policy_lot129", _SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    # The checks of the repository do not change during the run: scan them once (each
    # required_actions() / missing_actions() rescanned every check file). Only the
    # default tree is cached: a temporary tree is scanned on every call, and the policy
    # document (missing_actions(doc_path=...)) is never cached.
    scan, defaults = module.find_calls, (module.SERVICES_DIR, module.HELPERS_DIR, module.CORE_DIRS)
    repository_calls = functools.lru_cache(maxsize=None)(lambda: tuple(scan(*defaults)))

    def find_calls(services_dir=module.SERVICES_DIR, helpers_dir=module.HELPERS_DIR, core_dirs=module.CORE_DIRS):
        if (services_dir, helpers_dir, core_dirs) == defaults:
            return list(repository_calls())
        return scan(services_dir, helpers_dir, core_dirs)
    module.find_calls = find_calls
    return module


# --------------------------------------------------------------------------
# wafv2:ListResourcesForWebACL needs the associated service's action
# --------------------------------------------------------------------------

# Service Authorization Reference (WAF V2 "API operations" table) and the
# AWSWAFReadOnlyAccess managed policy v14.
_WAF_DEPENDENT = {
    'elasticloadbalancing:DescribeWebACLAssociation',
    'appsync:ListResourcesForWebACL',
    'cognito-idp:ListResourcesForWebACL',
    'apprunner:ListAssociatedServicesForWebAcl',
    'ec2:DescribeVerifiedAccessInstanceWebAclAssociations',
    'amplify:ListResourcesForWebACL',
    'amplifygen3:ListResourcesForWebACL',
    'elasticloadbalancing:ListProxyWafAssociations',
    'bedrock-agentcore:GatewayListResourcesForWebACL',
}
_WAF_FILE = 'kosty/providers/aws/services/waf/check_unassociated_acls.py'


def test_waf_dependent_actions_are_mapped(policy_check):
    assert set(policy_check.DEPENDENT_ACTIONS[('wafv2', 'ListResourcesForWebACL')]) == _WAF_DEPENDENT
    assert policy_check.actions_for_operation('wafv2', 'ListResourcesForWebACL')[0] == \
        'wafv2:ListResourcesForWebACL'
    assert policy_check.actions_for_operation('wafv2', 'ListWebACLs') == ['wafv2:ListWebACLs']


@pytest.mark.parametrize("action", sorted(_WAF_DEPENDENT))
def test_waf_dependent_action_is_required_and_documented(policy_check, tmp_path, action):
    """Bug: under the documented policy, ListResourcesForWebACL(ResourceType=APPSYNC)
    was denied (appsync:ListResourcesForWebACL missing), so aws-waf-001 could
    never report. Removing the action from the policy must fail the check."""
    required = policy_check.required_actions()
    assert any(p.startswith(_WAF_FILE) for p in required.get(action, []))
    assert policy_check.missing_actions() == {}
    with open(policy_check.DOC_PATH, encoding='utf-8') as fh:
        doc = fh.read()
    lines = [ln for ln in doc.splitlines(keepends=True)
             if not (re.fullmatch(r'\s*"[^"]+",?\s*', ln)
                     and policy_check.is_covered(action, [ln.strip().strip(',').strip('"')]))]
    assert len(lines) < len(doc.splitlines())
    (tmp_path / 'DOC.md').write_text(''.join(lines).replace('",\n            ],', '"\n            ],'),
                                     encoding='utf-8')
    assert action in policy_check.missing_actions(doc_path=str(tmp_path / 'DOC.md'))


# --------------------------------------------------------------------------
# aws-waf-001: a permission error on one resource type
# --------------------------------------------------------------------------

_REGIONAL_ARN = f"arn:aws:wafv2:eu-west-1:{ACCOUNT_ID}:regional/webacl/orphan/id1"
_EDGE_ARN = f"arn:aws:wafv2:us-east-1:{ACCOUNT_ID}:global/webacl/edge/1111"


def _error(code, message="x"):
    return ClientError({"Error": {"Code": code, "Message": message}}, "ListResourcesForWebACL")


def _run_waf001(acls, answer, collect=True, session=None):
    """Run aws-waf-001 over (scope, acl) pairs; answer(arn, type) returns the
    ResourceArns or raises."""
    from kosty.providers.aws.error_utils import collect_contained_errors
    from kosty.providers.aws.services.waf import check_unassociated_acls as mod
    waf = MagicMock()
    waf.list_resources_for_web_acl.side_effect = lambda WebACLArn, ResourceType: {
        "ResourceArns": answer(WebACLArn, ResourceType)}
    rows = [(waf, scope, acl, "eu-west-1") for scope, acl in acls]
    with patch.object(mod, "iter_web_acls", return_value=iter(rows)), \
            patch.object(mod, "get_account_id", return_value=ACCOUNT_ID):
        if not collect:
            return mod.check_unassociated_acls(session=session or MagicMock(), region="eu-west-1"), None, waf
        with collect_contained_errors("aws-waf-001", "eu-west-1") as contained:
            findings = mod.check_unassociated_acls(session=session or MagicMock(), region="eu-west-1")
    return findings, contained, waf


@pytest.mark.parametrize("denied", ["APPLICATION_LOAD_BALANCER", "APPSYNC", "AGENTCORE_GATEWAY"])
@pytest.mark.parametrize("attached_to", [None, "COGNITO_USER_POOL"])
def test_waf001_denied_type_leaves_association_unknown(denied, attached_to):
    """Bug: a permission error on APPSYNC was re-raised: the ACL's other
    resource types were never checked. Now the denied type makes the
    association unknown (not reported on a guess), the error is recorded,
    the other types are still checked, and the next ACL is still reported."""
    from kosty.providers.aws.services.waf._acls import REGIONAL_RESOURCE_TYPES
    first = {"Name": "first", "Id": "id1", "ARN": _REGIONAL_ARN}
    second = {"Name": "second", "Id": "id2", "ARN": _REGIONAL_ARN + "2"}

    def answer(arn, resource_type):
        if arn == first["ARN"] and resource_type == denied:
            raise _error("AccessDeniedException", "not authorized to perform: appsync:ListResourcesForWebACL")
        return ["arn:x"] if (arn == first["ARN"] and resource_type == attached_to) else []

    findings, contained, waf = _run_waf001([("REGIONAL", first), ("REGIONAL", second)], answer)
    assert [f.resource_id for f in findings] == ["second"]
    asked = [c.kwargs["ResourceType"] for c in waf.list_resources_for_web_acl.call_args_list
             if c.kwargs["WebACLArn"] == first["ARN"]]
    expected = list(REGIONAL_RESOURCE_TYPES)
    if attached_to:
        expected = expected[:expected.index(attached_to) + 1]
    assert asked == expected
    # recorded when the denied type was asked (an attachment found first ends the search)
    assert bool([m for m in contained.messages if "AccessDenied" in m]) is (denied in expected)


def test_waf001_unexpected_error_is_recorded():
    """An unexpected error on one type: association unknown and, now, recorded."""
    acl = {"Name": "a", "Id": "id1", "ARN": _REGIONAL_ARN}

    def answer(arn, resource_type):
        if resource_type == "APPSYNC":
            raise _error("InternalFailure")
        return []

    findings, contained, _ = _run_waf001([("REGIONAL", acl)], answer)
    assert findings == []
    assert [m for m in contained.messages if "InternalFailure" in m]


def test_waf001_unsupported_type_is_not_an_error():
    acl = {"Name": "a", "Id": "id1", "ARN": _REGIONAL_ARN}

    def answer(arn, resource_type):
        if resource_type in ("APPSYNC", "ELB_PROXY"):
            raise _error("WAFInvalidParameterException")
        return []

    findings, contained, _ = _run_waf001([("REGIONAL", acl)], answer)
    assert [f.resource_id for f in findings] == ["a"]
    assert contained.messages == []


def test_waf001_permission_text_in_unsupported_code_is_a_permission_error():
    """A permission error is never taken for 'type not offered here'."""
    acl = {"Name": "a", "Id": "id1", "ARN": _REGIONAL_ARN}

    def answer(arn, resource_type):
        if resource_type == "APPSYNC":
            raise _error("WAFInvalidOperationException", "AccessDenied on appsync:ListResourcesForWebACL")
        return []

    findings, contained, _ = _run_waf001([("REGIONAL", acl)], answer)
    assert findings == []
    assert contained.messages


@pytest.mark.parametrize("code,reported,recorded", [("AccessDeniedException", [], True),
                                                     ("InternalFailure", [], True),
                                                     ("WAFInvalidParameterException", ["edge"], False)])
def test_waf001_cloudfront_amplify_error(code, reported, recorded):
    from tests.test_regress_lot117_tests import _cloudfront_session
    session, _ = _cloudfront_session([{"Id": "E1", "WebACLId": ""}])
    acl = {"Name": "edge", "Id": "1111", "ARN": _EDGE_ARN}

    def answer(arn, resource_type):
        assert resource_type in ("AMPLIFY", "AMPLIFY_GEN_3")   # Amplify Gen 3 too (lot 188)
        raise _error(code)

    findings, contained, _ = _run_waf001([("CLOUDFRONT", acl)], answer, session=session)
    assert [f.resource_id for f in findings] == reported
    assert bool(contained.messages) is recorded


def test_waf001_credential_error_still_stops_the_check():
    acl = {"Name": "a", "Id": "id1", "ARN": _REGIONAL_ARN}

    def answer(arn, resource_type):
        raise _error("ExpiredToken")

    with pytest.raises(ClientError):
        _run_waf001([("REGIONAL", acl)], answer)


def test_waf001_permission_error_outside_the_engine_is_raised():
    """Outside the engine (check called directly) a permission error is raised,
    the convention of handle_check_error."""
    acl = {"Name": "a", "Id": "id1", "ARN": _REGIONAL_ARN}

    def answer(arn, resource_type):
        if resource_type == "APPSYNC":
            raise _error("AccessDeniedException")
        return []

    with pytest.raises(ClientError):
        _run_waf001([("REGIONAL", acl)], answer, collect=False)


# --------------------------------------------------------------------------
# check_iam_policy.py blind spots
# --------------------------------------------------------------------------

_BLIND_SPOTS = {
    "annotated": 'def _p(session):\n    hosts: object = session.client("ec2")\n    return hosts.describe_hosts()\n',
    "keyword": 'def _p(session):\n    c = session.client(service_name="ec2")\n    return c.describe_hosts()\n',
    "keyword_inline": 'def _p(session):\n    return session.client(service_name="ec2").describe_hosts()\n',
    "with": 'def _p(session):\n    with session.client("ec2") as cx:\n        cx.describe_hosts()\n',
    "with_two": 'def _p(session, f):\n    with f as y, session.client("ec2") as cx:\n        cx.describe_hosts()\n',
    "annotated_ifexp": ('def _p(session, r):\n    hx: object = session.client("ec2", region_name=r) if r '
                        'else session.client("ec2")\n    return hx.describe_hosts()\n'),
    "plain": 'def _p(session):\n    cx = session.client("ec2")\n    return cx.describe_hosts()\n',
}


@pytest.mark.parametrize("name", sorted(_BLIND_SPOTS))
def test_checker_resolves_every_client_binding(policy_check, tmp_path, name):
    """Bug: `c: T = session.client(...)`, `session.client(service_name=...)`
    and `with session.client(...) as c` escaped the policy check."""
    (tmp_path / "mod.py").write_text(_BLIND_SPOTS[name], encoding="utf-8")
    calls = policy_check.find_calls(services_dir=str(tmp_path), helpers_dir=None, core_dirs=())
    assert [(s, m) for s, m, _, _ in calls] == [("ec2", "describe_hosts")]
    assert list(policy_check.missing_actions(services_dir=str(tmp_path))) == ["ec2:DescribeHosts"]


def test_checker_ignores_non_client_bindings(policy_check, tmp_path):
    (tmp_path / "mod.py").write_text(
        'def _p(session, f):\n    n: int\n    n.describe_hosts()\n    m: int = 0\n    m.describe_hosts()\n'
        '    with open(f) as fh:\n        fh.read()\n'
        '    with open("f.txt") as fx:\n        fx.read()\n'
        '    c = session.client(service_name=f)\n    d: object = session.resource("s3")\n'
        '    e = session.client()\n    g = session.client(service_name=1)\n    g.describe_hosts()\n',
        encoding="utf-8")
    assert policy_check.find_calls(services_dir=str(tmp_path), helpers_dir=None, core_dirs=()) == []


def test_checker_api_gateway_resource_paths(policy_check, tmp_path):
    """Bug: apigateway:GET is granted only on /restapis, /apis and /domainnames:
    a call like get_usage_plans (/usageplans) passed the check."""
    (tmp_path / "mod.py").write_text(
        'def _p(session):\n    apigw = session.client("apigateway")\n    apigw.get_usage_plans()\n'
        '    apigw.get_stages(restApiId="a")\n    v2 = session.client("apigatewayv2")\n'
        '    v2.get_routes(ApiId="a")\n    apigw.get_api_keys()\n', encoding="utf-8")
    missing = policy_check.missing_actions(services_dir=str(tmp_path))
    assert sorted(missing) == ["apigateway:GET on arn:aws:apigateway:us-east-1::/apikeys",
                               "apigateway:GET on arn:aws:apigateway:us-east-1::/usageplans"]
    assert missing["apigateway:GET on arn:aws:apigateway:us-east-1::/usageplans"][0].endswith(":3")
    # the documented resources grant the paths the checks use
    resources = policy_check.required_resources()
    assert ("apigateway:GET", "arn:aws:apigateway:us-east-1::/restapis/x/stages") in resources
    assert ("apigateway:GET", "arn:aws:apigateway:us-east-1::/apis/x/routes") in resources
    assert ("apigateway:GET", "arn:aws:apigateway:us-east-1::/domainnames") in resources


def test_api_gateway_resource_mapping(policy_check):
    r = policy_check.api_gateway_resource
    assert r("apigateway", "GetUsagePlans") == "arn:aws:apigateway:us-east-1::/usageplans"
    assert r("apigateway", "GetStages") == "arn:aws:apigateway:us-east-1::/restapis/x/stages"
    assert r("apigatewayv2", "GetRoutes") == "arn:aws:apigateway:us-east-1::/apis/x/routes"
    assert r("apigatewayv2", "GetApis") == "arn:aws:apigateway:us-east-1::/apis"
    assert r("ec2", "DescribeHosts") is None
    # a query string in the request URI is not part of the resource
    assert all("?" not in r("apigateway", op) for op in policy_check._service_model("apigateway").operation_names)


def test_is_granted_on(policy_check):
    statements = [(["apigateway:GET"], ["arn:*:apigateway:*::/restapis", "arn:*:apigateway:*::/restapis/*"]),
                  (["ec2:Describe*"], ["*"])]
    assert policy_check.is_granted_on("apigateway:GET", "arn:aws:apigateway:us-east-1::/restapis/x", statements)
    assert not policy_check.is_granted_on("apigateway:GET", "arn:aws:apigateway:us-east-1::/usageplans", statements)
    assert not policy_check.is_granted_on("apigateway:GET", "arn:aws:apigateway:us-east-1::/RESTAPIS", statements)
    assert not policy_check.is_granted_on("apigateway:POST", "arn:aws:apigateway:us-east-1::/restapis", statements)
    assert policy_check.is_granted_on("ec2:DescribeHosts", "arn:aws:apigateway:us-east-1::/usageplans", statements)


def test_documented_statements(policy_check, tmp_path):
    doc = tmp_path / "DOC.md"
    doc.write_text('### Required Permissions\n```json\n{"Statement": ['
                   '{"Effect": "Allow", "Action": "apigateway:GET", "Resource": "*"},'
                   '{"Effect": "Deny", "Action": "ec2:*", "Resource": "*"},'
                   '{"Action": ["s3:ListBucket"], "Resource": ["arn:aws:s3:::b"]}]}\n```\n', encoding="utf-8")
    assert policy_check.documented_statements(str(doc)) == [(["apigateway:GET"], ["*"]),
                                                           (["s3:ListBucket"], ["arn:aws:s3:::b"])]
    assert policy_check.documented_actions(str(doc)) == ["apigateway:GET", "s3:ListBucket"]


def test_api_gateway_resource_granted_by_star(policy_check, tmp_path):
    (tmp_path / "mod.py").write_text(
        'def _p(session):\n    session.client("apigateway").get_usage_plans()\n', encoding="utf-8")
    doc = tmp_path / "DOC.md"
    doc.write_text('### Required Permissions\n```json\n{"Statement": ['
                   '{"Effect": "Allow", "Action": ["apigateway:GET"], "Resource": "*"}]}\n```\n',
                   encoding="utf-8")
    assert not [k for k in policy_check.missing_actions(services_dir=str(tmp_path), doc_path=str(doc))
                if k.startswith("apigateway")]
    doc.write_text('### Required Permissions\n```json\n{"Statement": ['
                   '{"Effect": "Allow", "Action": ["ec2:*"], "Resource": "*"}]}\n```\n', encoding="utf-8")
    # the action itself is missing: reported once, not again for its resource
    assert [k for k in policy_check.missing_actions(services_dir=str(tmp_path), doc_path=str(doc))
            if k.startswith("apigateway")] == ["apigateway:GET"]


# --------------------------------------------------------------------------
# Every documented kosty.yaml loads without an "unknown key" warning
# --------------------------------------------------------------------------

def _config_blocks():
    out = []
    for f in sorted(glob.glob(os.path.join(ROOT, 'docs', '*.md'))) + [os.path.join(ROOT, 'README.md')]:
        with open(f, encoding='utf-8') as fh:
            text = fh.read()
        for b in re.findall(r'```ya?ml\n(.*?)```', text, re.S):
            try:
                d = yaml.safe_load(b)
            except yaml.YAMLError:
                continue
            if isinstance(d, dict) and set(d) & {'default', 'profiles', 'exclude', 'thresholds'}:
                out.append((os.path.basename(f), b))
    with open(os.path.join(ROOT, 'kosty.yaml.example'), encoding='utf-8') as fh:
        out.append(('kosty.yaml.example', fh.read()))
    return out


def test_documented_config_blocks_cover_every_section():
    """The guard below sees exclude and thresholds keys (else it guards nothing)."""
    keys = set()
    for _, text in _config_blocks():
        d = yaml.safe_load(text) or {}
        keys |= set(d)
        for section in ('exclude', 'thresholds'):
            keys |= {f"{section}.{k}" for k in (d.get(section) or {})}
    assert {'default', 'profiles', 'exclude', 'thresholds'} <= keys
    assert {'exclude.accounts', 'exclude.regions', 'exclude.services', 'exclude.arns', 'exclude.tags'} <= keys
    assert any(k.startswith('thresholds.') for k in keys)


@pytest.mark.parametrize('name,text', _config_blocks())
def test_documented_config_has_no_unknown_key(tmp_path, capsys, name, text):
    """Bug guard: nothing tested kosty/core/config.py's key allow-lists
    (_TOP_LEVEL_KEYS, _EXCLUDE_KEYS, _THRESHOLD_KEYS): narrowing one still
    passed the suite. Every documented YAML block must load without
    'unknown key(s) ignored'."""
    from kosty.core.config import ConfigManager
    (tmp_path / 'k.yaml').write_text(text, encoding='utf-8')
    ConfigManager(config_file=str(tmp_path / 'k.yaml'))
    captured = capsys.readouterr()
    assert 'unknown key' not in captured.err + captured.out


def test_waf001_denied_type_then_unsupported_type_stays_unknown():
    """Review: a denied APPSYNC followed by an unsupported ELB_PROXY reset the
    unknown flag, and the ACL was reported unassociated on a guess."""
    acl = {"Name": "first", "Id": "id1", "ARN": _REGIONAL_ARN}

    def answer(arn, resource_type):
        if resource_type == "APPSYNC":
            raise _error("AccessDeniedException")
        if resource_type == "ELB_PROXY":
            raise _error("WAFInvalidParameterException")
        return []

    findings, contained, _ = _run_waf001([("REGIONAL", acl)], answer)
    assert findings == [] and any("AccessDenied" in m for m in contained.messages)
