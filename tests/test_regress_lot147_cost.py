"""Regression tests for lot 147 (3.13.1, 36th audit, cost): the issue count of the
console "TOP COST SAVINGS" lines, and cloudwatch-003's custom metric price tiers.
Offline: botocore Stubber (StubbedAWS), MagicMock paginators, reporters filled by
hand."""

import importlib
from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError

from kosty.core.models import Finding, FindingType, Severity
from kosty.core.reporter import CostOptimizationReporter
from kosty.providers.aws.error_utils import collect_contained_errors
from tests.aws_stubs import StubbedAWS

CW003 = "kosty.providers.aws.services.cloudwatch.check_unused_custom_metrics"


# --------------------------------------------------------------------------
# 1. TOP COST SAVINGS counts the cost findings of the line, not its security ones
# --------------------------------------------------------------------------

def _finding(i, ftype, savings=0.0, account="111111111111"):
    return Finding(check_id="aws-ec2-002" if ftype == FindingType.COST else "aws-ec2-005", service="EC2",
                   resource_id=f"i-{i:04d}", region="us-east-1", account_id=account, issue="x",
                   severity=Severity.HIGH, finding_type=ftype, monthly_savings=savings).to_dict()


def _ec2(cost, security, savings, account="111111111111"):
    """One account's EC2 findings, as EngineScanner._feed_reporter groups them ('audit')."""
    return ([_finding(i, FindingType.COST, savings / cost, account) for i in range(cost)]
            + [_finding(cost + i, FindingType.SECURITY, 0.0, account) for i in range(security)])


def _top(reporter):
    text = reporter.generate_summary_report()
    return text, text.split("TOP COST SAVINGS", 1)[1].split("\n\n", 1)[0].splitlines()[2:]


def test_top_cost_savings_count_only_the_cost_findings():
    """Bug (audit 36): 1 EC2 cost finding of $60.74 and 24 EC2 security findings printed
    "1. EC2 audit: $60.74/mo (25 issues)": the savings ranking counted the security
    findings of the service too."""
    reporter = CostOptimizationReporter()
    reporter.add_results("ec2", "audit", _ec2(1, 24, 60.74), "111111111111")
    text, lines = _top(reporter)
    assert lines == ["  1. EC2 audit: $60.74/mo (1 issues)"]
    # the rest of the summary still counts every finding
    assert "Total Issues: 25 (🔐 24 security, 💰 1 cost)" in text
    assert "  EC2 audit: 25 issues ($60.74/mo)" in text
    assert reporter.results["111111111111"]["ec2"]["audit"]["count"] == 25   # JSON / CSV rows


def test_top_cost_savings_count_per_account_of_an_organization():
    reporter = CostOptimizationReporter()
    reporter.add_results("ec2", "audit", _ec2(2, 5, 100.0, "111111111111"), "111111111111")
    reporter.add_results("ec2", "audit", _ec2(3, 1, 50.0, "222222222222"), "222222222222")
    _, lines = _top(reporter)
    assert lines == ["  1. 111111111111 EC2 audit: $100.00/mo (2 issues)",
                     "  2. 222222222222 EC2 audit: $50.00/mo (3 issues)"]


def test_top_cost_savings_count_legacy_type_key_and_unpriced_cost_findings():
    """A legacy dict's 'Type': 'Cost' is a cost finding (as in the 'Total Issues' line);
    a cost finding without a price is one of the line's cost findings too."""
    reporter = CostOptimizationReporter()
    reporter.add_results("rds", "audit", [
        {"Type": "Cost", "ResourceId": "db-1", "Region": "us-east-1", "monthly_savings": 30.0},
        {"type": "cost", "ResourceId": "db-2", "Region": "us-east-1", "monthly_savings": 0},
        {"type": "security", "ResourceId": "db-3", "Region": "us-east-1", "severity": "high"},
        {"ResourceId": "db-4", "Region": "us-east-1"}], "111111111111")
    text, lines = _top(reporter)
    assert lines == ["  1. RDS audit: $30.00/mo (2 issues)"]
    assert "Total Issues: 4 (🔐 2 security, 💰 2 cost)" in text


# --------------------------------------------------------------------------
# 2. cloudwatch-003: 10 metrics free, then $0.30 / $0.10 / $0.05 / $0.02 per metric
#    (https://aws.amazon.com/cloudwatch/pricing/): each unused metric is priced at what
#    deleting it alone saves, from the custom metric count of the region
# --------------------------------------------------------------------------

def _metrics(n, namespace="App", name=None):
    return [{"Namespace": namespace, "MetricName": name or f"m{i}",
             "Dimensions": [{"Name": "Host", "Value": f"h{i}"}] if name else []} for i in range(n)]


def _cw003(pages, alarms=(), error_page=None, truncated=False, **kwargs):
    """cloudwatch-003 on ListMetrics *pages* (StubbedAWS: a page not queued fails the test).
    *truncated*: the last page has a NextToken, the next page is not queued (not to be read);
    *error_page*: the page after the last one fails."""
    mod = importlib.import_module(CW003)
    aws = StubbedAWS()
    cw = aws.stub("cloudwatch")
    cw.add_response("describe_alarms", {"MetricAlarms": list(alarms)})
    for i, page in enumerate(pages):
        last = i == len(pages) - 1 and error_page is None and not truncated
        cw.add_response("list_metrics", dict({"Metrics": page}, **({} if last else {"NextToken": f"t{i}"})),
                        {"NextToken": f"t{i - 1}"} if i else {})
    if error_page is not None:
        cw.add_client_error("list_metrics", "InternalFailure", http_status_code=500)
    with aws:
        with collect_contained_errors("aws-cloudwatch-003", aws.region) as errors:
            findings = mod.check_unused_custom_metrics(session=aws.session, region=aws.region, **kwargs)
    return findings, errors.messages


def _cw003_big(metrics, alarms=(), **kwargs):
    """cloudwatch-003 on a large listing (MagicMock paginator: no Stubber validation of 10,000 metrics)."""
    mod = importlib.import_module(CW003)
    cw = MagicMock()
    pages = {"describe_alarms": [{"MetricAlarms": list(alarms)}],
             "list_metrics": [{"Metrics": metrics[i:i + 500]} for i in range(0, len(metrics), 500)]}
    cw.get_paginator.side_effect = lambda name: MagicMock(paginate=MagicMock(return_value=pages[name]))
    session = MagicMock()
    session.client.return_value = cw
    with patch.object(mod, "get_account_id", return_value="123456789012"):
        with collect_contained_errors("aws-cloudwatch-003", "us-east-1") as errors:
            findings = mod.check_unused_custom_metrics(session=session, region="us-east-1", **kwargs)
    assert errors.messages == []
    return findings


# a Metrics Insights alarm reading every App/Lat metric (they are used, still billed)
_INSIGHTS_ALARM = {"AlarmName": "lat", "Metrics": [{"Id": "q", "Expression": "SELECT AVG(Lat) FROM App"}]}


def _used(n):
    """n custom metrics an alarm uses (counted, billed, not reported): App/Lat[Host=h<i>]."""
    return _metrics(n, name="Lat")


def _unused(n, namespace="Other"):
    return _metrics(n, namespace=namespace)


def test_cw003_beyond_the_free_tier_one_metric_saves_its_tier_price():
    """Bug (audit 36): every unused custom metric was "$0.30/mo per custom metric" whatever
    the tiers. With 12 used metrics and one unused, deleting it saves $0.30: "at most"
    (detailed monitoring metrics and other accounts of an organization can lower it)."""
    [f], errors = _cw003([_used(12) + _unused(1)], alarms=[_INSIGHTS_ALARM])
    assert errors == []
    assert f.monthly_savings == 0.30
    assert f.risk.startswith("At most $0.30/mo — check dashboards before you stop publishing it.")
    assert "this region lists 13 custom metrics" in f.risk
    assert ("detailed monitoring metrics and, with consolidated billing, the other accounts of an AWS"
            " Organization count in the region's tiers too, the saving may be lower") in f.risk
    assert "free tier covers" not in f.risk


@pytest.mark.parametrize("custom,total", [(12, 0.60), (15, 1.50), (20, 3.00)])
def test_cw003_findings_together_save_no_more_than_the_free_tier_leaves(custom, total):
    """Review of lot 147: 12 unused metrics (all a region has) were $0.30 each, $3.60/mo,
    for $0.60 saved (the Free Tier's 10 metrics). Each is now priced at its share of
    what deleting them all saves: "About" (metrics in other regions take free tier
    metrics, which raises the saving, up to $0.30 each; detailed monitoring metrics and
    other accounts of an organization count in the region's tiers, which lowers it,
    $0.10 or less beyond 10,000 billed metrics: review of lot 147, "At least" was false)."""
    findings, _ = _cw003([_unused(custom)])
    assert len(findings) == custom
    assert round(sum(f.monthly_savings for f in findings), 2) == total
    price = total / custom
    assert {f.monthly_savings for f in findings} == {round(price, 2)}
    for f in findings:
        assert f.risk.startswith(f"About ${price:.2f}/mo — check dashboards")
        assert (f"the account's free tier covers part of these metrics: each is priced at its share of what"
                f" deleting the {custom} unused ones saves, ${total:.2f}/mo (metrics in the account's other"
                f" regions use free tier metrics, which raises it, up to $0.30 each; detailed monitoring"
                f" metrics and, with consolidated billing, the other accounts of an AWS Organization count in"
                f" the region's tiers, which lowers it: beyond 10,000 billed metrics it is $0.10 or less)"
                ) in f.risk
        assert "the saving may be lower" not in f.risk and "At least" not in f.risk


@pytest.mark.parametrize("custom", [1, 3, 10])
def test_cw003_ten_metrics_or_fewer_save_about_nothing(custom):
    """Within the free tier: about $0.00 (other regions' metrics can use it)."""
    findings, _ = _cw003([_unused(custom)])
    assert [f.monthly_savings for f in findings] == [0.0] * custom
    assert all(f.risk.startswith("About $0.00/mo") and f"deleting the {custom} unused ones saves, $0.00/mo"
               in f.risk for f in findings)


def test_cw003_used_metrics_take_free_tier_metrics_first():
    """Review of lot 147 (T1): 15 custom metrics, 3 used by an alarm, 12 unused: deleting the
    12 lowers the region's bill by $1.50 (15 to 3 metrics, the 10 free ones among them);
    the findings are $0.12 each, $1.44, not more (U - 1 in the share gave $1.56)."""
    findings, _ = _cw003([_used(3) + _unused(12)], alarms=[_INSIGHTS_ALARM])
    assert [f.monthly_savings for f in findings] == [0.12] * 12
    assert round(sum(f.monthly_savings for f in findings), 2) == 1.44 <= (_ref_bill(15) - _ref_bill(3)) / 100
    assert all(f.risk.startswith("About $0.12/mo") and "deleting the 12 unused ones saves, $1.50/mo" in f.risk
               and "this region lists 15 custom metrics" in f.risk for f in findings)


def test_cw003_part_unused_beyond_the_free_tier():
    """11 metrics, 1 used: 10 unused save $0.30 together ($0.03 each, rounded down); 11 used
    and 1 unused: $0.30, "at most" (the free tier is not involved)."""
    findings, _ = _cw003([_used(1) + _unused(10)], alarms=[_INSIGHTS_ALARM])
    assert [f.monthly_savings for f in findings] == [0.03] * 10
    assert all(f.risk.startswith("About $0.03/mo") and "this region lists 11 custom metrics" in f.risk
               for f in findings)
    findings, _ = _cw003([_used(10) + _unused(1)], alarms=[_INSIGHTS_ALARM])
    assert [f.monthly_savings for f in findings] == [0.30]
    assert findings[0].risk.startswith("At most $0.30/mo")


def _ref_bill(n):
    """Reference: cents a month for a region's n metrics, the 10 free ones among them."""
    def rate(p):
        return 0 if p <= 10 else 30 if p <= 10_000 else 10 if p <= 250_000 else 5 if p <= 1_000_000 else 2
    return sum(rate(p) for p in range(1, n + 1))


_GRID = ([(n, u) for n in range(1, 61) for u in range(1, n + 1)]
         + [(n, u) for n in range(9_990, 10_031, 5) for u in (1, 2, 5, 30)])


def test_cw003_no_subset_of_findings_overstates():
    """Review of lot 147 (brute force): for every region count N and number U of unused
    metrics, deleting any j of the U findings saves at least j times their price, also
    when the region has more metrics than counted (listing cut short) within the first
    tier (across a tier boundary more metrics lower the price: that is the "at most")."""
    mod = importlib.import_module(CW003)
    for n, u in _GRID:
        cents, _ = mod._unused_price(n, u)
        for more in ((0, 1, 5) if n + 5 <= 10_000 else (0,)):
            for j in range(1, u + 1):
                assert j * cents <= _ref_bill(n + more) - _ref_bill(n + more - j), (n, u, more, j, cents)


def test_cw003_whole_set_exact_below_the_free_tier():
    """When the free tier is involved (N - U < 10), all U findings together are what deleting
    them saves, rounded down to the cent; otherwise the price is the "deleted alone" one."""
    mod = importlib.import_module(CW003)
    for n, u in _GRID:
        cents, shared = mod._unused_price(n, u)
        total = _ref_bill(n) - _ref_bill(n - u)
        if n - u < 10:
            assert shared and cents == total // u, (n, u)
        else:
            assert not shared and cents == round(mod._metric_price(n) * 100), (n, u)


@pytest.mark.parametrize("used,price", [(9_999, 0.30), (10_000, 0.10)])
def test_cw003_beyond_ten_thousand_metrics_one_saves_ten_cents(used, price):
    """Bug (audit 36): beyond 10,000 metrics CloudWatch bills $0.10 per metric, not $0.30."""
    findings = _cw003_big(_used(used) + [{"Namespace": "App", "MetricName": "Debug", "Dimensions": []}],
                          alarms=[_INSIGHTS_ALARM])
    [finding] = findings
    assert finding.monthly_savings == price
    assert finding.risk.startswith(f"At most ${price:.2f}/mo")
    assert f"this region lists {used + 1:,} custom metrics" in finding.risk
    assert "the saving may be lower" in finding.risk


@pytest.mark.parametrize("count,price", [(1, 0.30), (10, 0.30), (10_000, 0.30), (10_001, 0.10), (250_000, 0.10),
                                         (250_001, 0.05), (1_000_000, 0.05), (1_000_001, 0.02),
                                         (50_000_000, 0.02)])
def test_cw003_metric_price_tiers(count, price):
    """$0.30 the first 10,000 metrics, $0.10 the next 240,000, $0.05 the next 750,000,
    $0.02 beyond 1,000,000 (CloudWatch pricing, "Metric for the first 10000" ...)."""
    assert importlib.import_module(CW003)._metric_price(count) == price


@pytest.mark.parametrize("count,cents", [(0, 0), (10, 0), (11, 30), (10_000, 299_700), (10_001, 299_710),
                                         (250_000, 2_699_700), (1_000_000, 6_449_700), (1_000_001, 6_449_702)])
def test_cw003_region_bill(count, cents):
    """Cents a month for a region's metrics, the Free Tier's 10 among them."""
    mod = importlib.import_module(CW003)
    assert mod._bill_cents(count) == cents
    if count <= 10_001:
        assert _ref_bill(count) == cents


def test_cw003_tier_text():
    [finding], _ = _cw003([_unused(1)])
    assert ("CloudWatch bills $0.30/mo per metric for the first 10,000 custom and detailed monitoring metrics"
            " of a region, $0.10 for the next 240,000, $0.05 for the next 750,000 and $0.02 beyond; the Free"
            " Tier's 10 metrics are per account (all regions together); this region lists 1 custom metrics"
            ) in finding.risk


def test_cw003_lowest_tier_is_a_lower_bound():
    """At the lowest price, deleting one alone saves exactly it; deleting several can take
    some back to a higher tier: "At least", and no "may be lower" note."""
    mod = importlib.import_module(CW003)
    with patch.object(mod, "METRIC_TIERS", ((2, 0.30), (3, 0.10), (4, 0.05), (None, 0.02))), \
            patch.object(mod, "FREE_METRICS", 0):
        findings, _ = _cw003([_unused(5)])
    assert [f.monthly_savings for f in findings] == [0.02] * 5
    assert all(f.risk.startswith("At least $0.02/mo") for f in findings)
    assert not any("may be lower" in f.risk or "free tier covers" in f.risk for f in findings)


def test_cw003_count_stopped_by_max_metrics_is_a_lower_bound():
    """The listing stops at max_metrics findings (the next page is not read): the region's
    count, every custom metric of the pages read, is then "at least" (the price, an upper
    bound, stays one: more metrics only lower it)."""
    findings, errors = _cw003([_used(12) + _unused(3)], alarms=[_INSIGHTS_ALARM], truncated=True, max_metrics=2)
    assert errors == [] and len(findings) == 2
    assert all("this region lists at least 15 custom metrics (the listing was not read to the end)" in f.risk
               and f.risk.startswith("At most $0.30/mo") for f in findings)


def test_cw003_listing_read_to_the_end_at_max_metrics_is_complete():
    """max_metrics reached on the last page: the count is complete (the rest of the page is
    counted, no other page is read)."""
    findings, _ = _cw003([_metrics(1, namespace="A"),
                          _metrics(1, namespace="AWS/EC2") + _metrics(2, namespace="B")], max_metrics=2)
    assert [f.resource_id for f in findings] == ["A/m0", "B/m0"]
    assert all("this region lists 3 custom metrics" in f.risk and "at least 3" not in f.risk for f in findings)


def test_cw003_max_metrics_reached_mid_page_counts_the_rest_of_the_page():
    findings, _ = _cw003([_metrics(5)], max_metrics=1)
    assert [f.resource_id for f in findings] == ["App/m0"]
    assert "this region lists 5 custom metrics" in findings[0].risk


def test_cw003_listing_error_keeps_the_first_page_as_a_lower_bound():
    """A ListMetrics page that fails: the metrics already listed are reported as before,
    the error is recorded, and the count is "at least"."""
    findings, errors = _cw003([_metrics(12)], error_page=1)
    assert len(errors) == 1 and "InternalFailure" in errors[0]
    assert [f.monthly_savings for f in findings] == [0.05] * 12
    assert all("this region lists at least 12 custom metrics" in f.risk for f in findings)


def test_cw003_describe_alarms_error_reports_nothing():
    mod = importlib.import_module(CW003)
    aws = StubbedAWS()
    aws.stub("cloudwatch").add_client_error("describe_alarms", "InternalFailure", http_status_code=500)
    with aws:
        with collect_contained_errors("aws-cloudwatch-003", aws.region) as errors:
            assert mod.check_unused_custom_metrics(session=aws.session, region=aws.region) == []
    assert len(errors.messages) == 1


def test_cw003_access_denied_outside_the_engine_still_raises():
    mod = importlib.import_module(CW003)
    aws = StubbedAWS()
    cw = aws.stub("cloudwatch")
    cw.add_response("describe_alarms", {"MetricAlarms": []})
    cw.add_client_error("list_metrics", "AccessDenied", http_status_code=403)
    with aws:
        with pytest.raises(ClientError):
            mod.check_unused_custom_metrics(session=aws.session, region=aws.region)


# --------------------------------------------------------------------------
# 3. The dashboard demo: cloudwatch-003's text is the check's, and computed risks have
#    templates (tests/test_regress_lot99_cost.py compared nothing for them)
# --------------------------------------------------------------------------

def _demo_items(name):
    import json
    from pathlib import Path
    data = json.loads((Path(__file__).resolve().parent.parent / "dashboard" / name).read_text(encoding="utf-8"))
    return [f for account in data["results"].values() for f in account] if isinstance(data.get("results"), dict) \
        else data


def test_demo_cloudwatch_003_text_is_the_checks():
    """Review of lot 147: the demo still said "$0.30/mo per custom metric"; it is now the text
    the check writes for a region with 14 custom metrics, 13 used by an alarm."""
    [demo] = [f for f in _demo_items("demo_full_audit.json") if f.get("check") == "aws-cloudwatch-003"]
    [finding], _ = _cw003([_used(13) + [{"Namespace": "Demo/App", "MetricName": "OrdersProcessed", "Dimensions": []}]],
                          alarms=[_INSIGHTS_ALARM])
    assert (demo["ResourceId"], demo["Risk"], demo["monthly_savings"]) == (
        finding.resource_id, finding.risk, finding.monthly_savings)


@pytest.mark.parametrize("check_id", ["aws-cloudwatch-003", "aws-ebs-007", "aws-ec2-003", "aws-ec2-005", "aws-ec2-007",
                                      "aws-iam-009", "aws-rds-001", "aws-sagemaker-001"])
def test_computed_risks_have_templates(check_id):
    """These checks build their risk in a variable, a helper, a module dict or a parameter:
    the lot 99 demo test found no template and compared nothing (it now fails then)."""
    from tests.test_regress_lot99_cost import _templates
    assert _templates(check_id, "risk")
