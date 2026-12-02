"""Regression tests for lot 109 (3.13.1, 29th audit): cost texts."""

import pytest


def test_capacity_block_gpu_has_no_cancel_advice():
    """Bug (lot 106): a Capacity Block GPU instance was told to "cancel or modify
    the reservation" (Capacity Blocks cannot be cancelled)."""
    from tests.test_regress_lot39_cost import _ec2
    [(_sev, _saving, risk)] = _ec2("idle", "p5.48xlarge", InstanceLifecycle="capacity-block",
                                   CapacityReservationId="cr-0123")
    assert "Capacity Block" in risk and "cancel or modify" not in risk


def test_capacity_reservation_note_stays_for_on_demand_reservations():
    from tests.test_regress_lot39_cost import _ec2
    [(_sev, _saving, risk)] = _ec2("idle", "g5.12xlarge", CapacityReservationId="cr-1")
    assert "Capacity Reservation cr-1" in risk


def _note(tags, situation, **instance):
    from kosty.providers.aws.services._pricing import managed_by_note
    return managed_by_note(dict({"Tags": [{"Key": k, "Value": "x"} for k in tags]}, **instance), situation)


def test_eks_stopped_node_may_be_in_its_warm_pool():
    assert "warm pool" in _note(["eks:nodegroup-name"], "stopped")


@pytest.mark.parametrize("key", ["aws:ec2:fleet-id", "aws:ec2spot:fleet-request-id"])
def test_fleet_advice(key):
    assert "maintain fleet" in _note([key], "idle") and "one-time fleet" in _note([key], "idle")
    assert "interruption" in _note([key], "stopped", InstanceLifecycle="spot")
    assert "interruption" not in _note([key], "stopped")


def test_oversized_advice_names_changeable_controls():
    assert "launch template version or a new node group" in _note(["eks:nodegroup-name"], "oversized")
    assert "add a smaller instance group" in _note(["aws:elasticmapreduce:job-flow-id"], "oversized")


def test_sagemaker_gpu_risk_mentions_provisioned_concurrency():
    from kosty.providers.aws.services.sagemaker.check_idle_endpoints import _idle_risk
    assert "(and serverless provisioned concurrency)" in _idle_risk(["ml.g5.xlarge"], 7, provisioned=True)
