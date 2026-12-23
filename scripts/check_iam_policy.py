#!/usr/bin/env python3
"""Check that the documented minimum IAM policy covers every AWS call the checks make.

Run it before a release, or after adding a check:

    python scripts/check_iam_policy.py           # report missing actions, exit 1 if any
    python scripts/check_iam_policy.py --list    # print every IAM action the checks need

How it works (offline, no AWS call):
1. Parse every module under kosty/providers/aws/services/, and the shared
   helpers directly under kosty/providers/aws/, with ast and find
   boto3 clients (``x = session.client('svc', ...)``) and the calls made on
   them (``x.describe_things(...)``, ``x.get_paginator('list_things')``).
2. Map each call to its API operation through the botocore service model, and
   the operation to its IAM action (service signing name + operation name,
   with the documented exceptions in ACTION_OVERRIDES), plus the actions of
   other services the operation also requires (DEPENDENT_ACTIONS).
3. Compare with the "Action" list of the JSON policy under
   "### Required Permissions" in docs/DOCUMENTATION.md (IAM wildcards and
   case-insensitive matching, as IAM evaluates them). API Gateway actions are
   HTTP verbs granted on resource paths: the request path of each call must
   also match a "Resource" of a statement granting the verb.
"""

import pathlib
import ast
import fnmatch
import json
import os
import re
import sys
from typing import Dict, Iterable, List, Set, Tuple

import botocore.session
from botocore import xform_name

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
SERVICES_DIR = os.path.join(ROOT, 'kosty', 'providers', 'aws', 'services')
# Shared helpers that receive a client and call AWS for the checks
# (cloudwatch_utils.metric_values, sg_utils.security_groups_by_id ...).
HELPERS_DIR = os.path.join(ROOT, 'kosty', 'providers', 'aws')
# The organization scan (ListAccounts, AssumeRole) and report saving
# (s3:PutObject) are in the core and the CLI.
CORE_DIRS = (os.path.join(ROOT, 'kosty', 'core'), os.path.join(ROOT, 'kosty', 'cli'))

# Actions of the *caller*, not of the read-only audit role: documented with the
# feature that needs them (doc file, text that must appear there).
DOCUMENTED_ELSEWHERE = {
    'sts:AssumeRole': ('docs/DOCUMENTATION.md', 'also needs `sts:AssumeRole`'),
    's3:PutObject': ('docs/DOCUMENTATION.md', '"s3:PutObject"'),
    's3:DeleteObject': ('docs/DOCUMENTATION.md', '"s3:DeleteObject"'),
}
DOC_PATH = os.path.join(ROOT, 'docs', 'DOCUMENTATION.md')

# Client methods that are not API operations.
NON_API_METHODS = {'get_paginator', 'get_waiter', 'can_paginate', 'close', 'generate_presigned_url'}

# Helpers that call an API operation named by their second argument.
PAGINATION_HELPERS = {'iter_items', 'iter_pages', 'iter_instances'}

# Functions that return a client: _sts(session).get_caller_identity().
HELPER_CLIENTS = {'_sts': 'sts'}

# Helper calls whose client could not be mapped to a service: their API calls
# would escape the coverage check, so main() reports them as a failure.
UNRESOLVED: List[str] = []

# IAM service prefix when it differs from the botocore signing name.
PREFIX_OVERRIDES = {
    'cloudwatch': 'cloudwatch',   # signing name is "monitoring"
}

# (boto3 service, API operation) -> IAM action, where the action name differs
# from the operation name. Source: the Service Authorization Reference page of
# each service ("Actions, resources, and condition keys").
ACTION_OVERRIDES = {
    ('s3', 'ListBuckets'): 's3:ListAllMyBuckets',
    ('s3', 'GetBucketEncryption'): 's3:GetEncryptionConfiguration',
    ('s3', 'GetPublicAccessBlock'): 's3:GetBucketPublicAccessBlock',
    ('s3', 'GetBucketLifecycleConfiguration'): 's3:GetLifecycleConfiguration',
    ('s3', 'GetBucketLifecycle'): 's3:GetLifecycleConfiguration',
    ('s3', 'GetBucketReplication'): 's3:GetReplicationConfiguration',
    ('s3', 'GetObjectLockConfiguration'): 's3:GetBucketObjectLockConfiguration',
    ('s3', 'GetBucketNotificationConfiguration'): 's3:GetBucketNotification',
    ('s3', 'ListMultipartUploads'): 's3:ListBucketMultipartUploads',
    ('s3', 'ListObjectsV2'): 's3:ListBucket',
    ('s3', 'ListObjects'): 's3:ListBucket',
    ('s3', 'ListObjectVersions'): 's3:ListBucketVersions',
    ('s3', 'HeadBucket'): 's3:ListBucket',
    ('s3control', 'GetPublicAccessBlock'): 's3:GetAccountPublicAccessBlock',
    ('budgets', 'DescribeBudgets'): 'budgets:ViewBudget',
    ('budgets', 'DescribeBudget'): 'budgets:ViewBudget',
}

# (boto3 service, API operation) -> the other IAM actions AWS also authorizes
# for the call. wafv2:ListResourcesForWebACL needs, per ResourceType, the
# associated service's action: the "API operations" table of the WAF V2 page
# of the Service Authorization Reference (appsync, elasticloadbalancing) and
# the AWSWAFReadOnlyAccess managed policy (v14) for the other types; each
# action is defined on its service's page.
DEPENDENT_ACTIONS = {
    ('wafv2', 'ListResourcesForWebACL'): (
        'elasticloadbalancing:DescribeWebACLAssociation',         # APPLICATION_LOAD_BALANCER
        'appsync:ListResourcesForWebACL',                         # APPSYNC
        'cognito-idp:ListResourcesForWebACL',                     # COGNITO_USER_POOL
        'apprunner:ListAssociatedServicesForWebAcl',              # APP_RUNNER_SERVICE
        'ec2:DescribeVerifiedAccessInstanceWebAclAssociations',   # VERIFIED_ACCESS_INSTANCE
        'amplify:ListResourcesForWebACL',                         # AMPLIFY
        'amplifygen3:ListResourcesForWebACL',                     # AMPLIFY (Gen 2 apps; AWSWAFReadOnlyAccess)
        'elasticloadbalancing:ListProxyWafAssociations',          # ELB_PROXY
        'bedrock-agentcore:GatewayListResourcesForWebACL',        # AGENTCORE_GATEWAY
    ),
}

_botocore = botocore.session.get_session()
_models: Dict[str, object] = {}


def _service_model(service: str):
    if service not in _models:
        _models[service] = _botocore.get_service_model(service)
    return _models[service]


def _operation(service: str, method: str):
    """The API operation of a client method ('list_buckets' -> 'ListBuckets'), or None."""
    try:
        model = _service_model(service)
    except Exception:
        return None
    return {xform_name(op): op for op in model.operation_names}.get(method)


def iam_action(service: str, method: str) -> str:
    """Return the IAM action for a boto3 client method, e.g. ('s3', 'list_buckets')."""
    operation = _operation(service, method)
    if operation is None:
        raise KeyError(f"{service}.{method} is not an API operation")
    return action_for_operation(service, operation)


def action_for_operation(service: str, operation: str) -> str:
    """Return the IAM action of an API operation, e.g. ('s3', 'ListBuckets')."""
    model = _service_model(service)
    if (service, operation) in ACTION_OVERRIDES:
        return ACTION_OVERRIDES[(service, operation)]
    if service in ('apigateway', 'apigatewayv2'):
        # API Gateway management actions are the HTTP verbs of the request.
        return f"apigateway:{model.operation_model(operation).http['method']}"
    prefix = PREFIX_OVERRIDES.get(service, model.signing_name)
    return f"{prefix}:{operation}"


def _client_service(call: ast.Call):
    """Return 'svc' for a ``<anything>.client('svc', ...)`` (or
    ``.client(service_name='svc')``) call, else None."""
    func = call.func
    if not (isinstance(func, ast.Attribute) and func.attr == 'client'):
        return None
    arg = call.args[0] if call.args else next(
        (k.value for k in call.keywords if k.arg == 'service_name'), None)
    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
        return arg.value
    return None


def _bindings(node: ast.AST):
    """(targets, value) of the name bindings a node makes: ``x = v``,
    ``x: T = v`` and ``with v as x``."""
    if isinstance(node, ast.Assign):
        return [(node.targets, node.value)]
    if isinstance(node, ast.AnnAssign):
        return [([node.target], node.value)]
    if isinstance(node, (ast.With, ast.AsyncWith)):
        return [([item.optional_vars], item.context_expr) for item in node.items]  # optional_vars may be None
    return []


def _module_clients(tree: ast.AST) -> Dict[str, str]:
    """Map variable/attribute names to the client service assigned to them."""
    names: Dict[str, str] = {}
    for node in ast.walk(tree):
        for targets, value in _bindings(node):
            if isinstance(value, ast.IfExp):
                # x = s.client('svc', region_name=r) if r else s.client('svc')
                value = value.body if isinstance(value.body, ast.Call) else value.orelse
            service = _client_service(value) if isinstance(value, ast.Call) else None
            if not service:
                continue
            for target in targets:
                if isinstance(target, ast.Name):
                    names[target.id] = service
                elif isinstance(target, ast.Attribute):
                    names[target.attr] = service
    return names


def _receiver_name(node: ast.AST):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


# AWS read operations (describe_instances, list_buckets, get_bucket_acl ...).
_API_VERB = re.compile(r'^(describe|list|get|batch_get|head|lookup|search|query|scan|simulate)_[a-z0-9_]+$')
# Parameters that are not AWS clients.
_NOT_CLIENTS = {'self', 'cls', 'session', 'config_manager', 'kwargs', 'snap', 'reporter', 'registry',
                'reg', 'loader', 'engine', 'scanner', 'ctx', 'manager', 'item', 'finding', 'perms'}


def _looks_like_unresolved_client_call(node: ast.Call, params: Set[str]) -> bool:
    """A read API call on a function parameter whose client was never resolved."""
    receiver = node.func.value
    return (isinstance(receiver, ast.Name) and receiver.id in params and receiver.id not in _NOT_CLIENTS
            and bool(_API_VERB.match(node.func.attr)))


def find_calls(services_dir: str = SERVICES_DIR, helpers_dir: str = HELPERS_DIR,
               core_dirs=CORE_DIRS) -> List[Tuple[str, str, str, int]]:
    """Return (service, method, file, line) for every client call in the plugins.

    Client variables are resolved per module first, then through the names
    used across all modules (helpers that receive a client as a parameter,
    e.g. ``def _get_actions(iam, ...)``).
    """
    trees = {}
    for root, dirs, files in os.walk(services_dir):
        dirs[:] = [d for d in dirs if d != '__pycache__']
        for filename in files:
            if filename.endswith('.py'):
                path = os.path.join(root, filename)
                with open(path, encoding='utf-8') as f:
                    trees[path] = ast.parse(f.read(), filename=path)
    if helpers_dir and os.path.isdir(helpers_dir):
        for filename in sorted(os.listdir(helpers_dir)):
            path = os.path.join(helpers_dir, filename)
            # pagination.py is the generic helper: its operation is a parameter.
            if filename.endswith('.py') and filename != 'pagination.py' and os.path.isfile(path):
                with open(path, encoding='utf-8') as f:
                    trees[path] = ast.parse(f.read(), filename=path)
    for core_dir in core_dirs or ():
        for filename in sorted(os.listdir(core_dir)):
            path = os.path.join(core_dir, filename)
            if filename.endswith('.py') and os.path.isfile(path):
                with open(path, encoding='utf-8') as f:
                    trees[path] = ast.parse(f.read(), filename=path)

    global_names: Dict[str, Set[str]] = {}
    module_names = {}
    for path, tree in trees.items():
        module_names[path] = _module_clients(tree)
        for name, service in module_names[path].items():
            global_names.setdefault(name, set()).add(service)

    def resolve(receiver, path, method=None):
        """Service of a client receiver. A name bound to several services in
        different modules (sm: sagemaker / secretsmanager) is resolved by
        which of them has the operation."""
        if isinstance(receiver, ast.Call):
            return _client_service(receiver)          # session.client('x').call()
        name = _receiver_name(receiver)
        if name in module_names[path]:
            return module_names[path][name]
        candidates = global_names.get(name) or set()
        if len(candidates) == 1:
            return next(iter(candidates))
        if len(candidates) > 1 and method:
            having = sorted(c for c in candidates if _operation(c, method))
            if len(having) == 1:
                return having[0]
            if not having or len(having) > 1:
                UNRESOLVED.append(f"{os.path.relpath(path, ROOT)}: {name}.{method}(...) client ambiguous "
                                  f"({', '.join(sorted(candidates))})")
        return None

    # Parameters of every function: a call on one of them whose client cannot
    # be resolved was silently skipped (helper receiving the client).
    param_names: Dict[str, Set[str]] = {}
    for path, tree in trees.items():
        names = param_names.setdefault(path, set())
        for fn in ast.walk(tree):
            if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                names.update(a.arg for a in fn.args.args + fn.args.kwonlyargs)

    calls = []
    for path, tree in trees.items():
        rel = os.path.relpath(path, ROOT)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            # Pagination helpers (kosty/providers/aws/pagination.py):
            # iter_items(client, 'op', ...), iter_pages(client, 'op', ...),
            # iter_instances(ec2, ...) -> describe_instances.
            # A client method passed as a value (run_in_executor(None, org.list_accounts)).
            for arg in node.args:
                if isinstance(arg, ast.Attribute) and arg.attr not in NON_API_METHODS:
                    ref_service = resolve(arg.value, path, arg.attr)
                    if ref_service and _operation(ref_service, arg.attr):
                        calls.append((ref_service, arg.attr, rel, node.lineno))
            helper = _receiver_name(node.func)
            # getattr(client, name): the operation is not known statically.
            if (isinstance(node.func, ast.Name) and node.func.id == 'getattr' and len(node.args) >= 2
                    and not isinstance(node.args[1], ast.Constant) and resolve(node.args[0], path)):
                UNRESOLVED.append(f"{rel}:{node.lineno}: getattr(<client>, <variable>): operation not resolved")
                continue
            if helper in PAGINATION_HELPERS and len(node.args) > 1 and helper != 'iter_instances' \
                    and not isinstance(node.args[1], ast.Constant):
                UNRESOLVED.append(f"{rel}:{node.lineno}: {helper}(<client>, <variable>): operation not resolved")
                continue
            if helper in PAGINATION_HELPERS and node.args:
                op_arg = node.args[1].value if (len(node.args) > 1 and isinstance(node.args[1], ast.Constant)) else None
                service = resolve(node.args[0], path, 'describe_instances' if helper == 'iter_instances' else op_arg)
                if not service:
                    UNRESOLVED.append(f"{rel}:{node.lineno}: {helper}(...) client not resolved")
                    continue
                if helper == 'iter_instances':
                    calls.append((service, 'describe_instances', rel, node.lineno))
                elif len(node.args) > 1 and isinstance(node.args[1], ast.Constant):
                    calls.append((service, node.args[1].value, rel, node.lineno))
                continue
            if not isinstance(node.func, ast.Attribute):
                continue
            method = node.func.attr
            receiver = node.func.value
            if (isinstance(receiver, ast.Call) and isinstance(receiver.func, ast.Name)
                    and receiver.func.id in HELPER_CLIENTS):
                calls.append((HELPER_CLIENTS[receiver.func.id], method, rel, node.lineno))
                continue
            if (isinstance(receiver, ast.Call) and not _client_service(receiver)
                    and _API_VERB.match(method)):
                UNRESOLVED.append(f"{rel}:{node.lineno}: <call>(...).{method}(...): client returned by a helper"
                                  " not resolved (add it to HELPER_CLIENTS)")
                continue
            if method == 'get_paginator' and node.args and not isinstance(node.args[0], ast.Constant) \
                    and resolve(receiver, path):
                UNRESOLVED.append(f"{rel}:{node.lineno}: get_paginator(<variable>): operation not resolved")
                continue
            op_name = (node.args[0].value if method == 'get_paginator' and node.args
                       and isinstance(node.args[0], ast.Constant) else method)
            service = resolve(node.func.value, path, op_name if op_name not in NON_API_METHODS else None)
            if not service:
                if _looks_like_unresolved_client_call(node, param_names.get(path, set())):
                    UNRESOLVED.append(f"{rel}:{node.lineno}: {_receiver_name(node.func.value)}.{method}(...) "
                                      f"client not resolved (a parameter never assigned from .client('...'))")
                continue
            if method == 'get_paginator' and node.args and isinstance(node.args[0], ast.Constant):
                calls.append((service, node.args[0].value, rel, node.lineno))
            elif method not in NON_API_METHODS:
                calls.append((service, method, rel, node.lineno))
    return calls


def required_actions(services_dir: str = SERVICES_DIR) -> Dict[str, List[str]]:
    """Return {iam_action: ["file:line", ...]} for every call the checks make.

    A call whose method is not an operation of the resolved service is skipped:
    the receiver is then not a client (e.g. a dict named like a client
    variable in another module), since such a call would fail at runtime.
    """
    actions: Dict[str, List[str]] = {}
    for service, method, rel, line in find_calls(services_dir):
        operation = _operation(service, method)
        if operation is None:
            continue
        for action in actions_for_operation(service, operation):
            actions.setdefault(action, []).append(f"{rel}:{line}")
    return actions


def actions_for_operation(service: str, operation: str) -> List[str]:
    """The IAM action of an operation followed by its DEPENDENT_ACTIONS."""
    return [action_for_operation(service, operation)] + list(DEPENDENT_ACTIONS.get((service, operation), ()))


def api_gateway_resource(service: str, operation: str):
    """The resource ARN an API Gateway call is authorized on
    (arn:aws:apigateway:us-east-1::/restapis/x/stages), or None for another
    service. IAM resource paths have no '/v2' prefix (/apis/<id>/routes) and
    no query string."""
    if service not in ('apigateway', 'apigatewayv2'):
        return None
    path = _service_model(service).operation_model(operation).http['requestUri'].split('?', 1)[0]
    if service == 'apigatewayv2' and path.startswith('/v2/'):
        path = path[len('/v2'):]
    return 'arn:aws:apigateway:us-east-1::' + re.sub(r'\{[^}]+\}', 'x', path)


def required_resources(services_dir: str = SERVICES_DIR) -> Dict[Tuple[str, str], List[str]]:
    """Return {(iam_action, resource_arn): ["file:line", ...]} for the calls
    authorized on a resource path (API Gateway)."""
    resources: Dict[Tuple[str, str], List[str]] = {}
    for service, method, rel, line in find_calls(services_dir):
        operation = _operation(service, method)
        resource = api_gateway_resource(service, operation) if operation else None
        if resource:
            key = (action_for_operation(service, operation), resource)
            resources.setdefault(key, []).append(f"{rel}:{line}")
    return resources


def documented_statements(doc_path: str = DOC_PATH) -> List[Tuple[List[str], List[str]]]:
    """Return (actions, resources) of each Allow statement of the policy under
    '### Required Permissions'."""
    with open(doc_path, encoding='utf-8') as f:
        text = f.read()
    section = text.split('### Required Permissions', 1)[1]
    block = re.search(r'```json\s*(\{.*?\})\s*```', section, re.S).group(1)
    policy = json.loads(block)
    statements = []
    for statement in policy['Statement']:
        if statement.get('Effect', 'Allow') != 'Allow':
            continue  # a Deny grants nothing
        value, resource = statement.get('Action', []), statement.get('Resource', [])
        statements.append(([value] if isinstance(value, str) else value,
                           [resource] if isinstance(resource, str) else resource))
    return statements


def documented_actions(doc_path: str = DOC_PATH) -> List[str]:
    """Return the Action list of the policy under '### Required Permissions'."""
    return [action for actions, _ in documented_statements(doc_path) for action in actions]


def is_granted_on(action: str, resource: str, statements) -> bool:
    """True when one statement grants the action on the resource (IAM
    wildcards; resource ARNs match case-sensitively)."""
    return any(is_covered(action, actions) and any(fnmatch.fnmatchcase(resource, r) for r in resources)
               for actions, resources in statements)


def is_covered(action: str, documented: Iterable[str]) -> bool:
    """Return True when an IAM action matches a documented action (wildcards allowed)."""
    action = action.lower()
    return any(fnmatch.fnmatchcase(action, pattern.lower()) for pattern in documented)


def missing_actions(services_dir: str = SERVICES_DIR, doc_path: str = DOC_PATH) -> Dict[str, List[str]]:
    """Return the required actions the documented policy does not grant."""
    documented = documented_actions(doc_path)
    missing = {}
    for action, places in sorted(required_actions(services_dir).items()):
        if is_covered(action, documented):
            continue
        elsewhere = DOCUMENTED_ELSEWHERE.get(action)
        if elsewhere and elsewhere[1] in pathlib.Path(os.path.join(ROOT, elsewhere[0])).read_text(encoding="utf-8"):
            continue  # caller-side permission, documented with its feature
        missing[action] = places
    statements = documented_statements(doc_path)
    for (action, resource), places in sorted(required_resources(services_dir).items()):
        if action not in missing and not is_granted_on(action, resource, statements):
            missing[f"{action} on {resource}"] = places
    return missing


def main() -> int:
    if '--list' in sys.argv:
        for action, places in sorted(required_actions().items()):
            print(f"{action:55} {places[0]}")
        return 0
    missing = missing_actions()
    if UNRESOLVED:
        print("Calls whose AWS client could not be resolved (not checked against the policy):",
              file=sys.stderr)
        for line in UNRESOLVED:
            print(f"  {line}", file=sys.stderr)
        return 1
    if not missing:
        print("Documented IAM policy covers every API call made by the checks.")
        return 0
    print("Actions used by checks but missing from docs/DOCUMENTATION.md:", file=sys.stderr)
    for action, places in missing.items():
        print(f"  {action:55} {places[0]}", file=sys.stderr)
    return 1


if __name__ == '__main__':
    sys.exit(main())
