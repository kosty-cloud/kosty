"""Regression tests for lot 99 (3.13.1, 26th audit): cost findings and demo texts."""

import ast
import json
import re
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from kosty.providers.aws.error_utils import collect_contained_errors

REPO = Path(__file__).resolve().parent.parent


# --------------------------------------------------------------------------
# 1. lb-001: unused / draining targets are idle; GWLB drops; fixed responses
# --------------------------------------------------------------------------

def _lb001(health, lb_type="application", listeners=None):
    from datetime import datetime, timezone
    from kosty.providers.aws.services.lb import check_load_balancers as mod
    elb = MagicMock()
    elb.describe_target_groups.return_value = {"TargetGroups": [{"TargetGroupArn": "tg"}]}
    elb.describe_target_health.return_value = {"TargetHealthDescriptions": health}
    elb.describe_listeners.return_value = {"Listeners": listeners or [{"DefaultActions": [{"Type": "forward"}]}]}
    session = MagicMock()
    session.client.return_value = elb
    lb = {"LoadBalancerName": "web", "LoadBalancerArn": "arn:aws:elasticloadbalancing:us-east-1:1:loadbalancer/x/web/1",
          "Type": lb_type, "CreatedTime": datetime(2025, 1, 1, tzinfo=timezone.utc)}
    with patch.object(mod, "iter_items", return_value=iter([lb])), patch.object(mod, "get_account_id", return_value="1"):
        with collect_contained_errors("aws-lb-001", "us-east-1"):
            return mod.check_no_healthy_targets(session=session, region="us-east-1")


@pytest.mark.parametrize("state,reason", [("unused", "Target.InvalidState"), ("unused", "Target.NotInUse"),
                                          ("draining", "Target.DeregistrationInProgress")])
def test_unused_or_draining_targets_are_idle(state, reason):
    """Bug (lot 96): stopped / terminated / draining targets were "fail-open"."""
    [finding] = _lb001([{"Target": {"Id": "i-1"}, "TargetHealth": {"State": state, "Reason": reason}}])
    assert finding.monthly_savings == 16.43 and finding.severity.value == "high"


def test_gateway_load_balancer_drops_traffic():
    [finding] = _lb001([{"Target": {"Id": "i-1"}, "TargetHealth": {"State": "unhealthy"}}], lb_type="gateway")
    assert "drops the traffic" in finding.issue and not finding.monthly_savings


def test_fixed_responses_with_an_empty_target_group_are_served():
    assert _lb001([], listeners=[{"DefaultActions": [{"Type": "fixed-response"}]}]) == []


# --------------------------------------------------------------------------
# 2. Oracle mounted replicas; price unknown notes
# --------------------------------------------------------------------------

def test_oracle_mounted_replicas_are_not_idle():
    from datetime import datetime, timezone
    from tests.test_regress_lot90_cost import _db
    import importlib
    replica = _db("dr", "oracle-ee", ReplicaMode="mounted", ReadReplicaSourceDBInstanceIdentifier="prod",
                  InstanceCreateTime=datetime(2025, 1, 1, tzinfo=timezone.utc), DBInstanceStatus="available")
    mod = importlib.import_module("kosty.providers.aws.services.rds.check_unused_read_replicas")
    with patch.object(mod, "iter_items", return_value=iter([replica])), patch.object(mod, "get_account_id", return_value="1"), \
            patch.object(mod, "metric_values", return_value={"dr": [0.0]}):
        with collect_contained_errors("aws-rds-003", "us-east-1"):
            assert mod.check_unused_read_replicas(session=MagicMock(), region="us-east-1") == []
    idle = importlib.import_module("kosty.providers.aws.services.rds.check_idle_instances")
    with patch.object(idle, "iter_items", return_value=iter([replica])), patch.object(idle, "get_account_id", return_value="1"), \
            patch.object(idle, "metric_values", return_value={}):
        with collect_contained_errors("aws-rds-001", "us-east-1"):
            assert idle.check_idle_instances(session=MagicMock(), region="us-east-1") == []


def test_multi_az_price_unknown_note():
    from tests.test_regress_lot90_cost import _db, _run
    [finding] = _run("check_multi_az_non_prod", "check_multi_az_non_prod",
                     [dict(_db("app-dev", MultiAZ=True), DBInstanceClass="db.zz9.large")])
    assert "price unknown for db.zz9.large" in finding.risk and not finding.monthly_savings


# --------------------------------------------------------------------------
# 3. Instances managed by Auto Scaling / EKS / Elastic Beanstalk
# --------------------------------------------------------------------------

@pytest.mark.parametrize("key,label", [("aws:autoscaling:groupName", "Auto Scaling group"),
                                       ("eks:nodegroup-name", "EKS node group"),
                                       ("elasticbeanstalk:environment-name", "Elastic Beanstalk environment")])
def test_managed_by_note(key, label):
    from kosty.providers.aws.services._pricing import managed_by_note
    note = managed_by_note({"Tags": [{"Key": key, "Value": "web"}]}, "lower its desired capacity")
    assert note == f" (managed by {label} web: lower its desired capacity)"
    assert managed_by_note({"Tags": []}, "x") == ""


def test_idle_and_oversized_checks_use_the_note():
    import inspect
    from kosty.providers.aws.services.ec2 import check_idle_instances, check_oversized_instances
    assert "managed_by_note(inst" in inspect.getsource(check_idle_instances)
    assert "managed_by_note(inst" in inspect.getsource(check_oversized_instances)


# --------------------------------------------------------------------------
# 4. Route 53 zones created by Cloud Map
# --------------------------------------------------------------------------

def test_cloud_map_zone_text():
    from kosty.providers.aws.services.route53 import check_unused_hosted_zones as mod
    r53 = MagicMock()
    r53.list_resource_record_sets.return_value = {"ResourceRecordSets": [{"Type": "NS", "Name": "svc.local."}]}
    session = MagicMock()
    session.client.return_value = r53
    zone = {"Id": "/hostedzone/Z1", "Name": "svc.local.", "Config": {"PrivateZone": True},
            "LinkedService": {"ServicePrincipal": "servicediscovery.amazonaws.com"}}
    with patch.object(mod, "iter_items", return_value=iter([zone])), patch.object(mod, "get_account_id", return_value="1"):
        with collect_contained_errors("aws-route53-001", "us-east-1"):
            [finding] = mod.check_unused_hosted_zones(session=session, region="us-east-1")
    assert "servicediscovery.amazonaws.com" in finding.risk and "Cloud Map" in finding.risk


# --------------------------------------------------------------------------
# 5. Every demo text follows its check's own template
# --------------------------------------------------------------------------

class _Text:
    """Regexes for the leading text a str expression of a check module can take
    (lot 147: a risk computed in a variable, a helper, a dict or a parameter yielded
    no template, so its demo text was never compared): a literal or f-string (a
    placeholder matches any text), the left of a +, both branches of an if-else, the
    returns of a module function, the values assigned to a name in the enclosing
    function or the module (a tuple unpacked from a module dict too), a parameter's
    arguments at the function's call sites."""

    def __init__(self, tree):
        self.parent = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
        self.module = tree
        self.functions = {}
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.functions.setdefault(node.name, []).append(node)

    def scope(self, node):
        while node in self.parent:
            node = self.parent[node]
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                return node
        return self.module

    def own_nodes(self, scope):
        """Nodes of a function or module, not of the functions defined in it."""
        todo = list(ast.iter_child_nodes(scope))
        while todo:
            node = todo.pop()
            yield node
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                todo.extend(ast.iter_child_nodes(node))

    def templates(self, node, seen=None):
        seen = set() if seen is None else seen
        if id(node) in seen:
            return []
        seen.add(id(node))
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return ["^" + re.escape(node.value)]
        if isinstance(node, ast.JoinedStr):
            return ["^" + "".join(re.escape(v.value) if isinstance(v, ast.Constant) else ".+?" for v in node.values)]
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return self.templates(node.left, seen)
        if isinstance(node, ast.IfExp):
            return self.templates(node.body, seen) + self.templates(node.orelse, seen)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            return [t for func in self.functions.get(node.func.id, ()) for n in self.own_nodes(func)
                    if isinstance(n, ast.Return) and n.value is not None for t in self.templates(n.value, seen)]
        if isinstance(node, ast.Name):
            return self.name(node.id, self.scope(node), seen)
        return []

    def name(self, name, scope, seen):
        out = []
        for n in self.own_nodes(scope):
            if not isinstance(n, ast.Assign):
                continue
            for target in n.targets:
                if isinstance(target, ast.Name) and target.id == name:
                    out += self.templates(n.value, seen)
                elif isinstance(target, ast.Tuple):
                    out += self.unpacked(target, name, n.value, seen)
        if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
            params = [a.arg for a in scope.args.args]
            if name in params:
                index = params.index(name)
                for call in ast.walk(self.module):
                    if isinstance(call, ast.Call) and isinstance(call.func, ast.Name) and call.func.id == scope.name:
                        args = [k.value for k in call.keywords if k.arg == name] + call.args[index:index + 1]
                        out += [t for a in args for t in self.templates(a, seen)]
            elif not out:
                out = self.name(name, self.scope(scope), seen)   # a closure or module name
        return out

    def unpacked(self, target, name, value, seen):
        """`severity, risk = _LEVELS[level]`: the element of every value of the module dict."""
        names = [e.id if isinstance(e, ast.Name) else None for e in target.elts]
        if name not in names or not (isinstance(value, ast.Subscript) and isinstance(value.value, ast.Name)):
            return []
        index = names.index(name)
        out = []
        for n in self.own_nodes(self.module):
            if (isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == value.value.id for t in n.targets)
                    and isinstance(n.value, ast.Dict)):
                out += [t for v in n.value.values if isinstance(v, ast.Tuple) and len(v.elts) > index
                        for t in self.templates(v.elts[index], seen)]
        return out
# Checks whose text is assembled from parts: the generic template of iam-009's
# issue=f"{label} {predicate}" is ^.+?\ .+? and accepted any text with a space (lot 149).
# Their real forms, from check_wildcard_policies (flag()'s labels, _wildcard_finding's
# predicates, _LEVELS' risks); test_regress_lot149_security checks the check's texts match.
_IAM009_ON = r"(?:Resource:\*|every resource \(NotResource\)|every resource \([^()]+\))"
_IAM009_WHAT = r"(?:uses Action:\*|uses a service-wide action \([^()]+\))"
# where a wildcard (or NotAction) applies when not on every resource (lot 191: NotAction too, and IAM
# principals / policies whose escalating writes it allows)
_IAM009_SCOPE = (r"(?: on specific resources| on IAM (?:roles|users|groups|policies)"
                 r"(?:, (?:users|groups))*(?: and (?:users|groups|policies))? \(privilege escalation\))?")
_COMPOSED = {
    ("aws-iam-009", "issue"): [
        r"^(?:Policy|Managed policy) '[^']+' (?:"
        + "|".join((r"uses NotAction \(every action except those listed\)" + _IAM009_SCOPE,
                    _IAM009_WHAT + _IAM009_SCOPE,
                    r"allows sensitive reads on " + _IAM009_ON,
                    r"grants read-only actions on " + _IAM009_ON,
                    r"writes telemetry only \(logs, traces, metrics\) on " + _IAM009_ON,
                    r"allows write actions on " + _IAM009_ON)) + r")$"],
    ("aws-iam-009", "risk"): ["^" + re.escape(text) + "$" for text in (
        "Broad read-only or telemetry-only access", "Every action of a service on specific resources",
        "Privilege escalation risk")],
}


def _templates(check_id, field):
    if (check_id, field) in _COMPOSED:
        return _COMPOSED[(check_id, field)]
    out = []
    for path in (REPO / "kosty" / "providers" / "aws" / "services").rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        if f'"{check_id}"' not in text:
            continue
        tree = ast.parse(text)
        resolver = _Text(tree)
        for node in ast.walk(tree):
            if isinstance(node, ast.keyword) and node.arg == field:
                out += resolver.templates(node.value)
    return out


def test_demo_texts_follow_the_checks():
    """Bug: ~40 demo issue / risk texts were paraphrases of the checks' own."""
    wrong = []
    for name in ("demo_full_audit.json", "demo_ai_audit.json"):
        data = json.loads((REPO / "dashboard" / name).read_text(encoding="utf-8"))
        items = []

        def walk(node):
            if isinstance(node, dict):
                if "check" in node and "severity" in node:
                    items.append(node)
                else:
                    for value in node.values():
                        walk(value)
            elif isinstance(node, list):
                for value in node:
                    walk(value)
        walk(data)
        for item in items:
            for field, key in (("issue", "Issue"), ("risk", "Risk")):
                if key not in item:
                    continue
                templates = _templates(item["check"], field)
                if not templates:
                    # lot 147: no template was a silent pass (a computed risk)
                    wrong.append((name, item["check"], key, "no template found in the check"))
                elif not any(re.match(t, item[key]) for t in templates):
                    wrong.append((name, item["check"], key))
    assert wrong == []
