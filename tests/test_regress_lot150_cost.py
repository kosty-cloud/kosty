"""Regression tests of lot 150 (audit 37, cost): cloudwatch-003 and the Free Tier.

AWS applies the CloudWatch Free Tier (10 metrics) "to the total usage across all accounts
in an AWS organization", not to each account
(https://docs.aws.amazon.com/awsaccountbilling/latest/aboutv2/useconsolidatedbilling-effective.html),
and to every region of an account together. Lot 147 gave each region of each account its
own 10 free metrics: 20 accounts of 10 unused metrics were $0.00 for $57.00 billed, and a
listing cut short got the free-tier share of the partial count. One region of one account
cannot tell whether its metrics are the free ones: each unused metric is priced at what
deleting it alone saves when the Free Tier is used elsewhere ("at most").
"""
import importlib

import pytest

from tests.test_regress_lot147_cost import _cw003, _INSIGHTS_ALARM, _unused, _used

CW003 = "kosty.providers.aws.services.cloudwatch.check_unused_custom_metrics"

_FREE = ("the Free Tier's 10 metrics are shared by every region of the account and, with consolidated"
         " billing, every account of the AWS Organization: deleting metrics it covers saves nothing")


def test_organization_member_accounts_do_not_each_get_ten_free_metrics():
    """Bug (audit 37): 20 member accounts with 10 unused custom metrics each were $0.00
    (each account's region took its own 10 free metrics); AWS bills $57.00/mo."""
    total = 0.0
    for _ in range(20):
        findings, errors = _cw003([_unused(10)])
        assert errors == [] and len(findings) == 10
        total += sum(f.monthly_savings for f in findings)
    assert round(total, 2) == 60.00   # at most: AWS bills 190 x $0.30 = $57.00
    assert total >= 57.00


@pytest.mark.parametrize("custom", [1, 3, 10, 12, 20])
def test_near_the_free_tier_each_metric_is_at_most_its_tier_price(custom):
    """A region with few custom metrics: $0.30 each, "At most", the Free Tier named as
    what can lower it (it was "About $0.00" up to 10 metrics, $0.05 for 12)."""
    findings, _ = _cw003([_unused(custom)])
    assert [f.monthly_savings for f in findings] == [0.30] * custom
    for f in findings:
        assert f.risk.startswith("At most $0.30/mo — check dashboards before you stop publishing it.")
        assert _FREE in f.risk
        assert "About" not in f.risk and "per account (all regions together)" not in f.risk


def test_listing_cut_short_is_not_given_a_free_tier_share():
    """Bug (audit 37): the first page held 450 AWS/* metrics and 50 unused custom metrics,
    more pages remained: each was "About $0.24" while deleting them saves $0.30 each once
    the region has 60 metrics. The partial count now gives the "deleted alone" price."""
    page = [{"Namespace": "AWS/EC2", "MetricName": f"v{i}", "Dimensions": []} for i in range(450)] + _unused(50)
    findings, errors = _cw003([page], truncated=True)
    assert errors == [] and len(findings) == 50
    assert {f.monthly_savings for f in findings} == {0.30}
    assert all(f.risk.startswith("At most $0.30/mo") and "this region lists at least 50 custom metrics" in f.risk
               for f in findings)


def test_free_tier_sentence_only_in_the_first_tier():
    """Beyond 10,000 metrics the Free Tier does not set the price of the region's last metric."""
    from tests.test_regress_lot147_cost import _cw003_big
    [finding] = _cw003_big(_used(10_000) + [{"Namespace": "App", "MetricName": "Debug", "Dimensions": []}],
                           alarms=[_INSIGHTS_ALARM])
    assert finding.monthly_savings == 0.10 and finding.risk.startswith("At most $0.10/mo")
    assert "Free Tier" not in finding.risk


def test_the_check_no_longer_shares_the_free_tier():
    mod = importlib.import_module(CW003)
    assert not hasattr(mod, "_unused_price") and not hasattr(mod, "_bill_cents")
