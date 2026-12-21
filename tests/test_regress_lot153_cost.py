"""Regression tests for lot 153 (3.13.1, 38th audit, cost).

1. cloudwatch-003 listed metrics without RecentlyActive: ListMetrics returns every
   metric with data in the past two weeks, CloudWatch bills a metric only in the hours
   it is sent. A metric no longer published was reported at $0.30, and stale metrics
   pushed the region's count into a cheaper tier.
2. Every dollar figure is a us-east-1 On-Demand list price in USD, in every region,
   and nothing said so: the console, the JSON reports, the dashboard and the docs now
   name the price basis (the figures themselves are unchanged).

Offline: botocore Stubber (StubbedAWS), a fake ListMetrics paginator, reporters
filled by hand, the dashboard's data helpers run with node."""

import glob
import importlib
import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from kosty.core.models import Finding, FindingType, ScanResult, Severity
from kosty.core.reporter import CostOptimizationReporter
from kosty.providers.aws.error_utils import collect_contained_errors
from tests.aws_stubs import StubbedAWS
from tests.test_regress_lot147_cost import _INSIGHTS_ALARM, _cw003, _unused, _used

CW003 = "kosty.providers.aws.services.cloudwatch.check_unused_custom_metrics"
REPO = Path(__file__).resolve().parent.parent


# --------------------------------------------------------------------------
# 1. cloudwatch-003: only the metrics published in the past three hours
# --------------------------------------------------------------------------

class _ListMetrics:
    """ListMetrics as documented: without RecentlyActive, every metric with data in the
    past two weeks; with RecentlyActive='PT3H' (the only value), those with data in the
    past three hours. *metrics*: (metric, hours since its last datapoint)."""

    def __init__(self, metrics):
        self.metrics = metrics
        self.calls = []

    def paginate(self, **kwargs):
        self.calls.append(kwargs)
        assert set(kwargs) <= {"RecentlyActive"} and kwargs.get("RecentlyActive", "PT3H") == "PT3H", kwargs
        window = 3 if kwargs.get("RecentlyActive") else 14 * 24
        listed = [metric for metric, age in self.metrics if age <= window]
        return [{"Metrics": listed[i:i + 500]} for i in range(0, len(listed), 500)] or [{"Metrics": []}]


def _cw003_aged(metrics, alarms=(), **kwargs):
    mod = importlib.import_module(CW003)
    listing = _ListMetrics(metrics)
    alarms_paginator = MagicMock(paginate=MagicMock(return_value=[{"MetricAlarms": list(alarms)}]))
    cw = MagicMock()
    cw.get_paginator.side_effect = lambda name: {"describe_alarms": alarms_paginator, "list_metrics": listing}[name]
    session = MagicMock()
    session.client.return_value = cw
    with patch.object(mod, "get_account_id", return_value="123456789012"):
        with collect_contained_errors("aws-cloudwatch-003", "us-east-1") as errors:
            findings = mod.check_unused_custom_metrics(session=session, region="us-east-1", **kwargs)
    assert errors.messages == []
    _cw003_aged.calls = listing.calls
    return findings


def _aged(metrics, hours):
    return [(metric, hours) for metric in metrics]


def test_cw003_metric_no_longer_published_is_not_reported():
    """Bug (audit 38): a metric whose publisher stopped 10 days ago was still listed and
    reported "published but not used", $0.30/mo, though CloudWatch no longer bills it."""
    assert _cw003_aged(_aged(_unused(1), 240)) == []
    # still published (data 1 hour ago): reported, as before
    [finding] = _cw003_aged(_aged(_unused(1), 1) + _aged(_unused(1, namespace="Old"), 240))
    assert (finding.resource_id, finding.monthly_savings) == ("Other/m0", 0.30)
    assert "this region lists 1 custom metrics published in the past 3 hours" in finding.risk


def test_cw003_stale_metrics_do_not_count_in_the_tiers():
    """Bug (audit 38): 9,995 metrics still published (alarmed) and 10 stale unused ones:
    the region bills 9,995 metrics, all at $0.30, kosty counted 10,005 and reported the
    10 stale ones "At most $0.10". Now the one unused metric still published is $0.30."""
    metrics = _aged(_used(9_995), 1) + _aged(_unused(10, namespace="Stale"), 200) + _aged(_unused(1), 2)
    [finding] = _cw003_aged(metrics, alarms=[_INSIGHTS_ALARM])
    assert finding.resource_id == "Other/m0" and finding.monthly_savings == 0.30
    assert finding.risk.startswith("At most $0.30/mo")
    assert "this region lists 9,996 custom metrics published in the past 3 hours" in finding.risk
    # the tiers still apply to the metrics published now
    [finding] = _cw003_aged(_aged(_used(10_000), 1) + _aged(_unused(1), 1), alarms=[_INSIGHTS_ALARM])
    assert finding.monthly_savings == 0.10 and finding.risk.startswith("At most $0.10/mo")


def test_cw003_asks_for_recently_active_metrics_on_every_page():
    """The request itself (Stubber expected params, validated against the botocore model:
    RecentlyActive exists in the minimum botocore): PT3H on the first page and the next."""
    findings, errors = _cw003([_unused(1), _unused(1, namespace="Next")])
    assert errors == [] and sorted(f.resource_id for f in findings) == ["Next/m0", "Other/m0"]
    _cw003_aged(_aged(_unused(1), 1))
    assert _cw003_aged.calls == [{"RecentlyActive": "PT3H"}]


def test_cw003_reads_on_after_empty_pages():
    """With RecentlyActive, "a page of results can contain few or no metrics and still
    include a NextToken. You need to continue making calls with the returned NextToken
    until no token is returned" (ListMetrics API reference); a page with no Metrics key
    at all is an empty page, not an error."""
    mod = importlib.import_module(CW003)
    aws = StubbedAWS()
    cw = aws.stub("cloudwatch")
    cw.add_response("describe_alarms", {"MetricAlarms": []})
    cw.add_response("list_metrics", {"NextToken": "t0"}, {"RecentlyActive": "PT3H"})
    cw.add_response("list_metrics", {"Metrics": [], "NextToken": "t1"}, {"RecentlyActive": "PT3H", "NextToken": "t0"})
    cw.add_response("list_metrics", {"Metrics": _unused(2)}, {"RecentlyActive": "PT3H", "NextToken": "t1"})
    with aws:
        with collect_contained_errors("aws-cloudwatch-003", aws.region) as errors:
            findings = mod.check_unused_custom_metrics(session=aws.session, region=aws.region)
    assert errors.messages == []
    assert [f.resource_id for f in findings] == ["Other/m0", "Other/m1"]
    assert all("this region lists 2 custom metrics published in the past 3 hours" in f.risk for f in findings)


def test_cw003_risk_says_sparse_metrics_come_and_go():
    """Review of lot 153: a metric sent less often than every 3 hours is listed only within
    about 3 hours of a datapoint; the risk text and SERVICES.md say so."""
    [finding] = _cw003_aged(_aged(_unused(1), 1))
    assert finding.risk.endswith("; a metric sent less often than every 3 hours is listed only within about 3"
                                 " hours of one of its datapoints")
    services = " ".join((REPO / "docs" / "SERVICES.md").read_text(encoding="utf-8").split())
    assert ("A metric sent less often than every three hours is billed only for the hours it is sent, and is"
            " listed only within about three hours of one of its datapoints") in services
    assert "50 minutes" in services


def test_cw003_docstring_says_what_is_listed():
    doc = importlib.import_module(CW003).check_unused_custom_metrics.__doc__
    assert "RecentlyActive=PT3H" in doc and "two weeks" not in doc


# --------------------------------------------------------------------------
# 2. The price basis of the dollar figures
# --------------------------------------------------------------------------

def _basis():
    from kosty.core.models import PRICING_BASIS
    return PRICING_BASIS


def _alb(region="sa-east-1", savings=16.43):
    return Finding(check_id="aws-lb-003", service="LB", resource_id="web", region=region,
                   account_id="123456789012", issue="ALB with no healthy targets", severity=Severity.MEDIUM,
                   finding_type=FindingType.COST, risk=f"${savings:.2f}/mo per ALB with no traffic served",
                   monthly_savings=savings)


def _security():
    return Finding(check_id="aws-s3-001", service="S3", resource_id="b", region="sa-east-1",
                   account_id="123456789012", issue="Public bucket", severity=Severity.HIGH,
                   finding_type=FindingType.SECURITY)


def test_pricing_basis_text():
    """One text for every report: the region, the price type, the currency, and that
    other regions (China: another currency) differ."""
    basis = _basis()
    for words in ("us-east-1", "On-Demand list prices", "USD", "other regions", "China regions", "CNY"):
        assert words in basis


def test_console_summary_names_the_price_basis():
    """Bug (audit 38): an ALB in sa-east-1 ($0.034/h, $24.82/mo) was reported at $16.43/mo,
    the us-east-1 price, with nothing naming the price basis."""
    reporter = CostOptimizationReporter()
    reporter.add_results("lb", "audit", [_alb().to_dict()], "123456789012")
    text = reporter.generate_summary_report()
    assert text.count(f"Pricing basis: {_basis()}") == 1
    lines = text.splitlines()
    assert lines[lines.index("Potential Annual Savings: $197.16") + 1] == f"Pricing basis: {_basis()}"
    assert "$16.43/mo" in text   # the figures are unchanged
    # no saving shown: no line
    reporter = CostOptimizationReporter()
    reporter.add_results("s3", "audit", [_security().to_dict()], "123456789012")
    assert "Pricing basis" not in reporter.generate_summary_report()


def test_json_reports_carry_the_price_basis(tmp_path, monkeypatch):
    """An additive top-level key: the reader of a JSON report learns the basis too."""
    monkeypatch.chdir(tmp_path)
    reporter = CostOptimizationReporter()
    reporter.add_results("lb", "audit", [_alb().to_dict()], "123456789012")
    data = json.loads(Path(reporter.save_json_report()).read_text(encoding="utf-8"))
    assert data["pricing_basis"] == _basis()
    assert data["results"]["123456789012"][0]["monthly_savings"] == 16.43
    from kosty.cli.utils import _serialize_findings_json
    data = json.loads(_serialize_findings_json([_alb().to_dict()], "lb", 1))
    assert data["pricing_basis"] == _basis() and data["results"][0]["monthly_savings"] == 16.43


def test_ai_json_report_carries_the_price_basis(tmp_path, monkeypatch):
    from tests.test_regress_lot78_core import _cli
    from kosty.providers.aws import session_utils
    session = MagicMock()
    session.get_credentials.return_value = object()
    with patch("kosty.cli.ai_commands._report_account", return_value="123456789012"), \
            patch("kosty.core.config.ConfigManager.get_aws_session", return_value=session), \
            patch.object(session_utils, "rejected_credentials", return_value=""), \
            patch("kosty.cli.ai_commands._run_scan", side_effect=lambda *a, **k: ScanResult()):
        _cli(tmp_path, monkeypatch, ["ai", "audit", "--output", "json"])
    [report] = glob.glob(str(tmp_path / "kosty_ai_*.json"))
    assert json.loads(Path(report).read_text(encoding="utf-8"))["pricing_basis"] == _basis()


def _profiles(savings):
    from kosty.core.multi_profile_runner import MultiProfileRunner
    runner = MultiProfileRunner.__new__(MultiProfileRunner)
    reporter = CostOptimizationReporter()
    reporter.add_results("lb", "audit", [_alb(savings=savings).to_dict()], "123456789012")
    runner.profiles = ["a"]
    runner.results = {"a": {"status": "success", "reporter": reporter, "errors": [], "timestamp": "t",
                            "total_issues": 1, "total_savings": savings}}
    runner.errors = {}
    return runner


def test_profiles_reports_and_summary_carry_the_price_basis(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)   # reports are confined to the current directory (lot 169)
    runner = _profiles(16.43)
    files = runner.save_reports(output_format="json", output_dir=str(tmp_path))
    for name in files:
        assert json.loads(Path(name).read_text(encoding="utf-8"))["pricing_basis"] == _basis(), name
    assert len(files) == 2
    runner.print_summary()
    assert capsys.readouterr().out.count(f"Pricing basis: {_basis()}") == 1
    _profiles(0).print_summary()
    assert "Pricing basis" not in capsys.readouterr().out


def test_service_console_names_the_price_basis_only_with_savings(capsys):
    from kosty.cli.utils import _output_findings
    _output_findings([_alb(), _security()], "lb", "console")
    out = capsys.readouterr().out
    assert out.count(f"Pricing basis: {_basis()}") == 1
    assert out.index("Pricing basis") > out.index("$16.43/mo per ALB")   # after the findings
    _output_findings([_security(), _alb(savings=0.0)], "lb", "console")
    assert "Pricing basis" not in capsys.readouterr().out


def test_json_output_prints_no_console_line(tmp_path, monkeypatch, capsys):
    """--output json writes files, stdout only says where: no pricing line there."""
    from kosty.cli.utils import _output_findings
    monkeypatch.chdir(tmp_path)
    _output_findings([_alb()], "lb", "json", session=None)
    out = capsys.readouterr().out
    assert "Pricing basis" not in out and "JSON report saved" in out
    [report] = glob.glob(str(tmp_path / "kosty_lb_*.json"))
    assert json.loads(Path(report).read_text(encoding="utf-8"))["pricing_basis"] == _basis()


def test_ai_console_names_the_price_basis_with_verbose_savings(tmp_path, monkeypatch):
    """`kosty ai` shows a finding's savings with --verbose only: the line goes with them."""
    from tests.test_regress_lot78_core import _cli
    from kosty.providers.aws import session_utils
    session = MagicMock()
    session.get_credentials.return_value = object()
    endpoint = Finding(check_id="aws-sagemaker-001", service="SageMaker", resource_id="ep", region="eu-west-1",
                       account_id="123456789012", issue="Idle endpoint", severity=Severity.HIGH,
                       finding_type=FindingType.COST, monthly_savings=83.95)

    unpriced = Finding(check_id="aws-bedrock-001", service="Bedrock", resource_id="gr", region="eu-west-1",
                       account_id="123456789012", issue="No guardrail", severity=Severity.HIGH,
                       finding_type=FindingType.SECURITY)

    def run(args, findings):
        with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=session), \
                patch.object(session_utils, "rejected_credentials", return_value=""), \
                patch("kosty.cli.ai_commands._run_scan", side_effect=lambda *a, **k: ScanResult(findings=findings)):
            return _cli(tmp_path, monkeypatch, args).output

    out = run(["ai", "audit", "--verbose", "--output", "console"], [endpoint])
    assert "Savings: $83.95/mo" in out and out.count(f"Pricing basis: {_basis()}") == 1
    assert "Pricing basis" not in run(["ai", "audit", "--output", "console"], [endpoint])
    assert "Pricing basis" not in run(["ai", "audit", "--verbose", "--output", "console"], [unpriced])


def test_dashboard_reads_the_price_basis():
    from tests.test_regress_lot24_docs_tests import _node
    out = _node("""
    console.log(JSON.stringify([pricingBasis({"pricing_basis": "us-east-1 prices"}), pricingBasis({}),
                                pricingBasis(null), pricingBasis({"pricing_basis": 3})]));
    """)
    assert out == ["us-east-1 prices", "", "", ""]
    html = (REPO / "dashboard" / "index.html").read_text(encoding="utf-8")
    assert html.count("Pricing basis: {basis}") == 3   # overview card, cost banner, --profiles notice
    # shown with savings only, as on the console (review of lot 153)
    assert html.count("{basis && costStats.totalMonthlySavings > 0 && (") == 1
    assert html.count("{basis && Number(data.total_savings) > 0 && (") == 1
    banner = html.split("{isCost && stats.totalMonthlySavings > 0 && (", 1)[1].split("Stat cards", 1)[0]
    assert "Pricing basis: {basis}" in banner


def test_demo_reports_carry_the_price_basis():
    for name in ("demo_full_audit.json", "demo_ai_audit.json"):
        data = json.loads((REPO / "dashboard" / name).read_text(encoding="utf-8"))
        assert data["pricing_basis"] == _basis(), name
    # the generator (which does not import kosty) writes kosty's text
    import importlib.util
    spec = importlib.util.spec_from_file_location("demo_gen", REPO / "scripts" / "generate_demo_dashboard.py")
    demo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(demo)
    assert demo.build_report([])["pricing_basis"] == _basis()


def test_docs_name_the_price_basis():
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    assert "actual monthly amounts" not in readme
    for doc in ("README.md", "docs/SERVICES.md", "docs/CLI_REFERENCE.md", "dashboard/README.md"):
        text = " ".join((REPO / doc).read_text(encoding="utf-8").split())
        assert "us-east-1 On-Demand list prices" in text and "CNY" in text, doc
    for doc in ("docs/CLI_REFERENCE.md", "dashboard/README.md", "docs/MULTI_PROFILE_GUIDE.md"):
        assert "pricing_basis" in (REPO / doc).read_text(encoding="utf-8"), doc


def test_plugin_authors_are_told_the_price_basis():
    """Review of lot 153: _pricing.py invited plugins to price other regions through the
    Pricing API, ARCHITECTURE_V3 said nothing of the basis: both contradicted pricing_basis."""
    import kosty.providers.aws.services._pricing as pricing
    doc = " ".join(pricing.__doc__.split())
    assert "Pricing API directly" not in doc and "us-east-1 On-Demand list prices in USD" in doc
    [row] = [line for line in (REPO / "docs" / "ARCHITECTURE_V3.md").read_text(encoding="utf-8").splitlines()
             if line.startswith("| `monthly_savings`")]
    assert "USD at us-east-1 On-Demand list prices" in row and "pricing_basis" in row
