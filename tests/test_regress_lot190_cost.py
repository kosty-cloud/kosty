"""Regression tests of lot 190 (audit 51, cost).

1. ec2-002 / ec2-003 said "price unknown" ($0) for 827 of the 1,290 non-accelerated
   us-east-1 instance types (m8i / c8i / r8i and their -flex, m8a, m7gd, c7gn, c6in, r5b,
   r7iz, m5zn, x2gd, x2iedn, i4g, i7i, d3, h1, t8i, u7i, 101 metal sizes ...): the hand-written
   EC2_HOURLY listed about 200 types and the family scaling priced a type only when a sibling
   was listed. EC2_HOURLY is now every type of the public price list (us-east-1 Linux
   On-Demand, shared tenancy, no pre-installed software), generated into _ec2_prices.py by
   scripts/generate_ec2_prices.py; the scaling covers only a type missing from it.
2. sg-003 called "likely unused" the security group of an Inactive VPC Lambda function: after
   14 idle days Lambda reclaims its Hyperplane ENIs (Lambda Developer Guide, "Giving Lambda
   functions access to resources in an Amazon VPC", "Lambda function states"), so no network
   interface carries the group; deleting it breaks the function. A group named by the
   configuration of a Lambda function (every version), an ECS service, an RDS / Aurora /
   DocumentDB / Neptune or Redshift database, an EKS cluster or node group, a SageMaker
   notebook instance or Studio domain is in use; a failed read reports nothing (unknown).

Prices: the public AWS price list of the EC2 On-Demand pricing page, us-east-1 Linux,
published 2026-12-11T17:48:25Z (the values below are the price list's).
"""
import importlib.util
import json
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from kosty.providers.aws.error_utils import collect_contained_errors
from kosty.providers.aws.services import _pricing
from kosty.providers.aws.services._pricing import (HOURS_PER_MONTH, downsize, ec2_monthly, is_accelerated,
                                                   is_smallest_size, next_smaller_size)
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS

ROOT = Path(__file__).resolve().parents[1]

# us-east-1 Linux On-Demand $/hour, from the price list (2026-12-11)
LIST = {
    "m8i.large": 0.10584, "m8i.xlarge": 0.21168, "m8i.48xlarge": 10.16064, "m8i.metal-96xl": 20.32128,
    "c6in.2xlarge": 0.4536, "c6in.4xlarge": 0.9072, "r7iz.2xlarge": 0.744, "m7gd.xlarge": 0.2136,
    "x2gd.2xlarge": 0.668, "m8a.4xlarge": 0.97376, "u7i-12tb.224xlarge": 125.58182,
    "c8i-flex.large": 0.08902, "c8i-flex.xlarge": 0.17804, "i7i.metal-24xl": 9.0605, "t8i.nano": 0.00624,
    "t8i.small": 0.02496, "r8i.large": 0.13892, "m5zn.metal": 3.9641, "d3.xlarge": 0.499, "h1.2xlarge": 0.468,
    "g6e.xlarge": 1.861, "c4.xlarge": 0.199, "i4i.xlarge": 0.343,
}


def _monthly(hourly):
    return round(hourly * HOURS_PER_MONTH, 2)


# --------------------------------------------------------------------------
# 1. EC2 prices: every type of the price list
# --------------------------------------------------------------------------

@pytest.mark.parametrize("instance_type", sorted(LIST))
def test_price_list_types_are_priced_at_the_list_price(instance_type):
    """Bug: m8i.xlarge, c6in.4xlarge, r7iz.2xlarge, m7gd.xlarge, x2gd.2xlarge, m8a.4xlarge ...
    were $0 ("price unknown"); c4.xlarge / i4i.xlarge were scaled from another size (up to
    0.57% off)."""
    assert ec2_monthly(instance_type) == _monthly(LIST[instance_type])


def test_the_table_is_the_generated_price_list():
    from kosty.providers.aws.services import _ec2_prices
    assert _pricing.EC2_HOURLY is _ec2_prices.EC2_LIST_HOURLY
    assert len(_ec2_prices.EC2_LIST_HOURLY) == 1392
    assert len({t.split(".")[0] for t in _ec2_prices.EC2_LIST_HOURLY}) == 174
    assert _ec2_prices.PUBLISHED == "2026-12-11T17:48:25Z"
    assert all(isinstance(p, float) and p > 0 for p in _ec2_prices.EC2_LIST_HOURLY.values())
    for instance_type, hourly in LIST.items():
        assert _ec2_prices.EC2_LIST_HOURLY[instance_type] == hourly


def test_table_digest():
    """Every price of the table, pinned: a hand edit fails here. After running
    scripts/generate_ec2_prices.py on a new price list (its --check against the saved copy:
    0 differences), update the digest."""
    import hashlib
    table = _pricing.EC2_HOURLY
    text = "\n".join(f"{t} {p!r}" for t, p in sorted(table.items()))
    assert hashlib.sha256(text.encode("utf-8")).hexdigest() == (
        "4cb54bd68a639cee303900b02bbf5f2540e9f89d31c541cbc75f5ec3a7f8a94b")


def test_every_listed_type_is_priced_exactly():
    """Every type of the table, accelerated too, at its price (no scaling, no rounding of the
    hourly price)."""
    for instance_type, hourly in _pricing.EC2_HOURLY.items():
        assert ec2_monthly(instance_type) == round(hourly * HOURS_PER_MONTH, 2), instance_type


def test_family_scaling_only_for_a_type_missing_from_the_table():
    assert "m8i.64xlarge" not in _pricing.EC2_HOURLY
    # a size launched after the table: scaled from a sibling (prices are linear in size)
    assert ec2_monthly("m8i.64xlarge") == pytest.approx(0.10584 * 128 * HOURS_PER_MONTH, abs=0.02)
    assert ec2_monthly("c5.48xlarge") == pytest.approx(0.085 * 96 * HOURS_PER_MONTH, abs=0.02)
    assert ec2_monthly("zz9.large") == 0.0              # unknown family
    # families whose listed prices are not linear in size, or with one size: not guessed
    # (u-6tb1.metal = its 112xlarge: $67,750 scaled from the 56xlarge, $39,858 listed)
    for instance_type in ("u-6tb1.metal", "hpc7g.32xlarge", "x8i.128xlarge", "u7i-12tb.448xlarge"):
        assert ec2_monthly(instance_type) == 0.0, instance_type
    assert ec2_monthly("g6e.64xlarge") == 0.0           # accelerated: not linear, never scaled
    assert "p3.4xlarge" not in _pricing.EC2_HOURLY and ec2_monthly("p3.4xlarge") == 0.0   # p3 is linear: never scaled either
    assert ec2_monthly("m8i.bogus") == 0.0              # unknown size
    assert ec2_monthly("m8i") == 0.0


def test_linear_families():
    from kosty.providers.aws.services._pricing import _linear_in_size
    families = {t.split(".")[0] for t in _pricing.EC2_HOURLY if not is_accelerated(t)}
    assert sorted(f for f in families if not _linear_in_size(f)) == [
        "hpc7g", "u-3tb1", "u-6tb1", "u7i-12tb", "u7i-6tb", "u7i-8tb", "u7in-16tb", "u7in-24tb", "u7in-32tb", "x8i"]
    assert _linear_in_size("c4") and _linear_in_size("i4i")   # within 1% (0.5%, 0.3%)
    with patch.dict(_pricing.EC2_HOURLY, {"zz1.large": 0.1, "zz1.xlarge": 0.2021}):
        assert not _linear_in_size("zz1")                    # 1.05% apart
    with patch.dict(_pricing.EC2_HOURLY, {"zz1.large": 0.1, "zz1.xlarge": 0.2019, "zz1.metal": 9.0}):
        assert _linear_in_size("zz1")                        # 0.95%; metal has no size
        assert ec2_monthly("zz1.2xlarge") == round(0.1 * 4 * HOURS_PER_MONTH, 2)
    assert not _linear_in_size("zz1")


def _non_accelerated():
    return sorted(t for t in _pricing.EC2_HOURLY if not is_accelerated(t))


def test_size_ladders_know_every_listed_type():
    """next_smaller_size names a type of the table, strictly cheaper (the most expensive of
    the cheaper sizes), for every non-accelerated type that is not its family's smallest;
    is_smallest_size holds exactly when no size of the family is cheaper (hpc7g: every size
    at one price; u7i: one size)."""
    table = _pricing.EC2_HOURLY
    checked = smallest = 0
    for instance_type in _non_accelerated():
        family, hourly = instance_type.split(".")[0], table[instance_type]
        cheaper = [t for t, p in table.items() if t.split(".")[0] == family and p < hourly]
        assert is_smallest_size(instance_type) is (not cheaper), instance_type
        if not cheaper:
            smallest += 1
            continue
        target = next_smaller_size(instance_type)
        assert target in table and table[target] < hourly, (instance_type, target)
        nearest = max(table[t] for t in cheaper if "metal" not in t)
        assert table[target] == nearest, (instance_type, target)
        saving, to = downsize(instance_type, ec2_monthly)
        assert to == target and saving == round(ec2_monthly(instance_type) - ec2_monthly(target), 2) > 0
        checked += 1
    assert (checked, smallest) == (1145, 145)


@pytest.mark.parametrize("instance_type,target", [
    ("m8i.metal-96xl", "m8i.48xlarge"), ("m8i.96xlarge", "m8i.48xlarge"), ("c8i-flex.xlarge", "c8i-flex.large"),
    ("m5zn.metal", "m5zn.6xlarge"), ("i7i.metal-24xl", "i7i.16xlarge"), ("t8i.small", "t8i.micro"),
    ("c6in.4xlarge", "c6in.2xlarge"), ("x2gd.2xlarge", "x2gd.xlarge"),
])
def test_new_families_downsize_targets(instance_type, target):
    assert next_smaller_size(instance_type) == target and not is_smallest_size(instance_type)


@pytest.mark.parametrize("instance_type", ["u7i-12tb.224xlarge", "c8i-flex.large", "d3.xlarge", "h1.2xlarge",
                                           "r8i.large", "t8i.nano", "hpc7g.16xlarge"])
def test_smallest_sizes(instance_type):
    assert is_smallest_size(instance_type)


# --- the checks ---------------------------------------------------------------

def _instance(instance_type):
    return {"InstanceId": "i-1", "InstanceType": instance_type, "State": {"Name": "running"},
            "LaunchTime": datetime(2024, 1, 1, tzinfo=timezone.utc)}


def _run(check_name, instance_type, cpu, network=False):
    from kosty.providers.aws.services.ec2 import check_idle_instances, check_oversized_instances
    module = check_idle_instances if check_name == "check_idle_instances" else check_oversized_instances
    aws = StubbedAWS()
    aws.stub("ec2").add_response("describe_instances", {"Reservations": [{"Instances": [_instance(instance_type)]}]})
    cw = aws.stub("cloudwatch")
    cw.add_response("get_metric_data", {"MetricDataResults": [
        {"Id": "q0", "StatusCode": "Complete", "Values": [cpu] * 100,
         "Timestamps": [datetime(2025, 1, 1, tzinfo=timezone.utc)] * 100}]})
    if network:
        cw.add_response("get_metric_data", {"MetricDataResults": [
            {"Id": "q0", "StatusCode": "Complete", "Values": [], "Timestamps": []},
            {"Id": "q1", "StatusCode": "Complete", "Values": [], "Timestamps": []}]})
    with aws, collect_contained_errors("aws-ec2", aws.region) as errors:
        findings = getattr(module, check_name)(session=aws.session, region=aws.region)
    assert errors.messages == []
    return findings


@pytest.mark.parametrize("instance_type", ["m8i.xlarge", "u7i-12tb.224xlarge", "i7i.metal-24xl"])
def test_ec2_002_idle_instance_of_a_new_family_is_priced(instance_type):
    """Bug (auditor's repro): an idle m8i.xlarge said "price unknown for m8i.xlarge", $0."""
    [finding] = _run("check_idle_instances", instance_type, 0.3, network=True)
    hourly = _pricing.EC2_HOURLY[instance_type]
    assert finding.monthly_savings == _monthly(hourly) > 0
    assert "price unknown" not in finding.risk


def test_ec2_002_accelerated_instance_still_carries_no_saving():
    [finding] = _run("check_idle_instances", "g6e.xlarge", 0.3, network=True)
    assert finding.monthly_savings == 0   # GPU use not measured: as before


def test_ec2_003_oversized_c6in_saves_the_difference_with_the_next_size():
    """Bug (auditor's repro): an oversized c6in.4xlarge said "price unknown for c6in.4xlarge"."""
    [finding] = _run("check_oversized_instances", "c6in.4xlarge", 3.0)
    assert finding.risk == "Low CPU — downsize to c6in.2xlarge"
    assert finding.monthly_savings == round(_monthly(0.9072) - _monthly(0.4536), 2) == 331.13


def test_ec2_003_metal_size_moves_to_the_next_listed_size():
    [finding] = _run("check_oversized_instances", "m8i.metal-96xl", 3.0)
    assert finding.risk == "Low CPU — downsize to m8i.48xlarge"
    assert finding.monthly_savings == round(_monthly(20.32128) - _monthly(10.16064), 2)


def test_ec2_003_single_size_family_not_reported():
    from kosty.providers.aws.services.ec2 import check_oversized_instances
    aws = StubbedAWS()
    aws.stub("ec2").add_response("describe_instances", {"Reservations": [{"Instances": [
        _instance("u7i-12tb.224xlarge")]}]})
    aws.stub("cloudwatch")   # no metric read: nothing to judge
    with aws:
        assert check_oversized_instances.check_oversized_instances(session=aws.session, region=aws.region) == []


# --- the generator --------------------------------------------------------------

def _generator():
    spec = importlib.util.spec_from_file_location("generate_ec2_prices", ROOT / "scripts" / "generate_ec2_prices.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _record(instance_type, price, **extra):
    record = {"rateCode": "X.JRTCKXETXF.6YS6EN2CT7", "price": price, "Location": "US East (N. Virginia)",
              "Instance Type": instance_type, "Operating System": "Linux", "Pre Installed S/W": "NA",
              "License Model": "No License required", "vCPU": "2"}
    record.update(extra)
    return record


def _document(*records, **manifest):
    head = {"serviceId": "ec2", "currencyCode": "USD", "source": "ec2-ondemand-without-sec-sel",
            "hawkFilePublicationDate": "2026-12-11T17:48:25Z"}
    head.update(manifest)
    return {"manifest": head,
            "regions": {"US East (N. Virginia)": {f"{r['Instance Type']} key": r for r in records}}}


FIXTURE = _document(_record("m8i.xlarge", "0.2116800000"), _record("m8i.large", "0.1058400000"),
                    _record("m8i.metal-48xl", "10.1606400000"), _record("m8i.48xlarge", "10.1606400000"),
                    _record("u7i-12tb.224xlarge", "125.5818200000"), _record("c5.metal", "4.0800000000"),
                    _record("c5.large", "0.0850000000"), _record("t3.nano", "0.0052000000"))


def _load_rendered(text, tmp_path):
    path = tmp_path / "_ec2_prices_fixture.py"
    path.write_text(text, encoding="utf-8")
    spec = importlib.util.spec_from_file_location("_ec2_prices_fixture", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_generator_renders_every_price_exactly(tmp_path):
    gen = _generator()
    published, prices = gen.parse(json.loads(json.dumps(FIXTURE)))
    assert published == "2026-12-11T17:48:25Z"
    module = _load_rendered(gen.render(published, prices), tmp_path)
    assert module.EC2_LIST_HOURLY == {r["Instance Type"]: float(r["price"])
                                      for r in FIXTURE["regions"]["US East (N. Virginia)"].values()}
    assert module.PUBLISHED == published
    # one line per family, smallest size first, bare metal last
    assert module._FAMILIES["m8i"] == "large 0.10584 xlarge 0.21168 48xlarge 10.16064 metal-48xl 10.16064"
    assert module._FAMILIES["c5"] == "large 0.085 metal 4.08"


def test_generator_wraps_long_families(tmp_path):
    gen = _generator()
    sizes = ["large", "xlarge"] + [f"{n}xlarge" for n in (2, 4, 8, 12, 16, 24, 32, 48, 64, 96)]
    document = _document(*[_record(f"m9z.{size}", f"{0.1234567 * (i + 1):.10f}") for i, size in enumerate(sizes)])
    published, prices = gen.parse(document)
    text = gen.render(published, prices)
    assert max(len(line) for line in text.splitlines() if "m9z" in line or line.startswith(" " * 12)) <= gen.WIDTH
    module = _load_rendered(text, tmp_path)
    assert module.EC2_LIST_HOURLY == {k: float(v) for k, v in prices.items()} and len(prices) == 12


def test_the_committed_module_is_what_the_generator_writes():
    """The module's text is render()'s output for its own table (hand edits show up)."""
    from kosty.providers.aws.services import _ec2_prices
    gen = _generator()
    prices = {t: format(__import__("decimal").Decimal(repr(p)).normalize(), "f")
              for t, p in _ec2_prices.EC2_LIST_HOURLY.items()}
    text = (ROOT / "kosty" / "providers" / "aws" / "services" / "_ec2_prices.py").read_text(encoding="utf-8")
    assert text == gen.render(_ec2_prices.PUBLISHED, prices)


@pytest.mark.parametrize("document,message", [
    (_document(_record("m5.large", "0.096"), source="ec2-ondemand-with-sec-sel"), "not the"),
    (_document(_record("m5.large", "0.096"), currencyCode="CNY"), "not the"),
    (_document(_record("m5.large", "0.096", **{"Operating System": "Windows"})), "Operating System"),
    (_document(_record("m5.large", "0.096", **{"Pre Installed S/W": "SQL Std"})), "Pre Installed"),
    (_document(_record("m5.large", "0.096", **{"License Model": "Bring your own license"})), "License Model"),
    (_document(_record("m5.large", "0.096", Location="US West (Oregon)")), "Location"),
    (_document(_record("m5.large", "0")), "price"),
    (_document(_record("m5large", "0.096")), "instance type"),
    (_document(), "no instance type"),
])
def test_generator_refuses_another_price_list(document, message):
    gen = _generator()
    with pytest.raises(gen.PriceListError, match=message):
        gen.parse(document)


def test_generator_refuses_two_prices_for_one_type():
    gen = _generator()
    document = _document(_record("m5.large", "0.096"))
    document["regions"]["US East (N. Virginia)"]["other"] = _record("m5.large", "0.097")
    with pytest.raises(gen.PriceListError, match="two prices"):
        gen.parse(document)
    document["regions"]["US East (N. Virginia)"]["other"] = _record("m5.large", "0.0960000")
    assert gen.parse(document)[1] == {"m5.large": "0.096"}


def test_generator_refuses_another_region():
    gen = _generator()
    document = _document(_record("m5.large", "0.096"))
    document["regions"]["US West (Oregon)"] = {}
    with pytest.raises(gen.PriceListError, match="expected only"):
        gen.parse(document)


def test_generator_check_and_write_modes(tmp_path, capsys):
    gen = _generator()
    source = tmp_path / "linux.json"
    source.write_text(json.dumps(FIXTURE), encoding="utf-8")
    output = tmp_path / "out.py"
    assert gen.main(["--input", str(source), "--output", str(output), "--check"]) == 1   # missing
    assert not output.exists()
    assert gen.main(["--input", str(source), "--output", str(output)]) == 0
    assert gen.main(["--input", str(source), "--output", str(output), "--check"]) == 0
    output.write_text(output.read_text(encoding="utf-8") + "# edited\n", encoding="utf-8")
    assert gen.main(["--input", str(source), "--output", str(output), "--check"]) == 1
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(_document(_record("m5.large", "0.096"), source="other")), encoding="utf-8")
    assert gen.main(["--input", str(bad), "--output", str(output)]) == 2
    assert "not the" in capsys.readouterr().err


def test_generator_fetches_only_the_documented_url():
    """Without --input it reads PRICE_LIST_URL (here a recorder: nothing is fetched)."""
    gen = _generator()
    seen = []

    class _Answer:
        def __init__(self, body):
            self.body = body

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self):
            return self.body

    def _urlopen(url, timeout=None):
        seen.append((url, timeout))
        return _Answer(json.dumps(FIXTURE).encode("utf-8"))

    with patch.object(gen.urllib.request, "urlopen", _urlopen):
        assert gen.load() == FIXTURE
    assert seen == [(gen.PRICE_LIST_URL, 60)]
    assert "ec2-ondemand-without-sec-sel/US%20East%20(N.%20Virginia)/Linux/index.json" in gen.PRICE_LIST_URL


# --------------------------------------------------------------------------
# 2. sg-003: groups named by a resource configuration are in use
# --------------------------------------------------------------------------

def _group(group_id, name=None, ingress=()):
    return {"GroupId": group_id, "GroupName": name or group_id[3:], "VpcId": "vpc-1",
            "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
                               "UserIdGroupPairs": [{"GroupId": g, "UserId": ACCOUNT_ID}]} for g in ingress]}


def _stub_sources(aws, functions=(), ecs=None, db_instances=(), db_clusters=(), redshift=(), eks=None,
                  notebooks=None, domains=None, stop_after=None):
    """Queue the configuration reads of sg-003, in its order; *stop_after* names the last
    service read (the one a test makes fail)."""
    aws.stub("lambda").add_response("list_functions", {"Functions": list(functions)}, {"FunctionVersion": "ALL"})
    if stop_after == "lambda":
        return
    stub = aws.stub("ecs")
    clusters = ecs or {}
    stub.add_response("list_clusters", {"clusterArns": list(clusters)}, {})
    for cluster, services in clusters.items():
        stub.add_response("list_services", {"serviceArns": [s["serviceArn"] for s in services]}, {"cluster": cluster})
        for start in range(0, len(services), 10):
            batch = services[start:start + 10]
            stub.add_response("describe_services", {"services": batch, "failures": []},
                              {"cluster": cluster, "services": [s["serviceArn"] for s in batch]})
    if stop_after == "ecs":
        return
    aws.stub("rds").add_response("describe_db_instances", {"DBInstances": list(db_instances)}, {})
    aws.stub("rds").add_response("describe_db_clusters", {"DBClusters": list(db_clusters)}, {})
    aws.stub("redshift").add_response("describe_clusters", {"Clusters": list(redshift)}, {})
    if stop_after == "redshift":
        return
    stub = aws.stub("eks")
    clusters = eks or {}
    stub.add_response("list_clusters", {"clusters": list(clusters)}, {})
    for name, (cluster, nodegroups) in clusters.items():
        stub.add_response("describe_cluster", {"cluster": cluster}, {"name": name})
        stub.add_response("list_nodegroups", {"nodegroups": [n["nodegroupName"] for n in nodegroups]},
                          {"clusterName": name})
        for nodegroup in nodegroups:
            stub.add_response("describe_nodegroup", {"nodegroup": nodegroup},
                              {"clusterName": name, "nodegroupName": nodegroup["nodegroupName"]})
    if stop_after == "eks":
        return
    stub = aws.stub("sagemaker")
    notebooks = notebooks or {}
    stub.add_response("list_notebook_instances", {"NotebookInstances": [
        {"NotebookInstanceName": n, "NotebookInstanceArn": f"arn:aws:sagemaker:us-east-1:{ACCOUNT_ID}:notebook-instance/{n}",
         "CreationTime": datetime(2025, 1, 1), "LastModifiedTime": datetime(2025, 1, 1)} for n in notebooks]}, {})
    for name, groups in notebooks.items():
        stub.add_response("describe_notebook_instance", {"NotebookInstanceName": name, "SecurityGroups": groups,
                                                         "NotebookInstanceStatus": "Stopped"},
                          {"NotebookInstanceName": name})
    domains = domains or {}
    stub.add_response("list_domains", {"Domains": [{"DomainId": d, "DomainName": d} for d in domains]}, {})
    for domain_id, detail in domains.items():
        stub.add_response("describe_domain", dict(detail, DomainId=domain_id), {"DomainId": domain_id})


def _sg003(groups, attached=(), allow_errors=False, **sources):
    from kosty.providers.aws.services.sg.check_security_groups import check_unused_security_groups
    aws = StubbedAWS()
    ec2 = aws.stub("ec2")
    ec2.add_response("describe_security_groups", {"SecurityGroups": groups}, {})
    ec2.add_response("describe_network_interfaces", {"NetworkInterfaces": [
        {"NetworkInterfaceId": "eni-1", "Groups": [{"GroupId": g, "GroupName": g} for g in attached]}]}, {})
    configure = sources.pop("configure", None)
    if not sources.pop("no_reads", False):
        _stub_sources(aws, **sources)
    if configure:
        configure(aws)
    with aws, collect_contained_errors("aws-sg-003", aws.region) as errors:
        findings = check_unused_security_groups(session=aws.session, region=aws.region)
    if not allow_errors:
        assert errors.messages == []
    return findings, errors.messages


def _ids(groups, **sources):
    return [f.resource_id for f in _sg003(groups, **sources)[0]]


def _function(name, groups, version="$LATEST", state=None):
    function = {"FunctionName": name, "Version": version,
                "FunctionArn": f"arn:aws:lambda:us-east-1:{ACCOUNT_ID}:function:{name}:{version}",
                "VpcConfig": {"SubnetIds": ["subnet-1"], "SecurityGroupIds": groups, "VpcId": "vpc-1"}}
    if state:
        function["State"] = state
    return function


def test_auditor_repro_inactive_lambda_group_is_in_use():
    """Bug: the Inactive function's ENI was reclaimed, sg-003 reported its group."""
    groups = [_group("sg-0lambda", name="fn-sg"), _group("sg-lone")]
    assert _ids(groups, functions=[_function("fn", ["sg-0lambda"], state="Inactive")]) == ["sg-lone"]


def test_lambda_published_version_keeps_its_own_groups():
    """A published version keeps the VPC configuration it was published with: every version
    is listed (FunctionVersion=ALL)."""
    groups = [_group("sg-old"), _group("sg-new"), _group("sg-lone")]
    functions = [_function("fn", ["sg-new"]), _function("fn", ["sg-old"], version="3")]
    assert _ids(groups, functions=functions) == ["sg-lone"]


def test_lambda_function_without_vpc_counts_nothing():
    functions = [{"FunctionName": "fn", "Version": "$LATEST"},
                 {"FunctionName": "fn2", "Version": "$LATEST", "VpcConfig": {"SecurityGroupIds": [], "SubnetIds": []}}]
    assert _ids([_group("sg-lone")], functions=functions) == ["sg-lone"]


def test_group_referenced_by_a_configured_group_is_in_use_too():
    groups = [_group("sg-fn", ingress=["sg-admin"]), _group("sg-admin"), _group("sg-lone")]
    assert _ids(groups, functions=[_function("fn", ["sg-fn"])]) == ["sg-lone"]


def _ecs_service(arn, groups=None, deployments=(), task_sets=()):
    service = {"serviceArn": arn, "serviceName": arn.rsplit("/", 1)[1], "desiredCount": 0, "runningCount": 0}
    if groups is not None:
        service["networkConfiguration"] = {"awsvpcConfiguration": {"subnets": ["subnet-1"], "securityGroups": groups}}
    if deployments:
        service["deployments"] = [{"id": f"ecs-svc/{i}", "networkConfiguration": {"awsvpcConfiguration": {
            "subnets": ["subnet-1"], "securityGroups": g}}} for i, g in enumerate(deployments)]
    if task_sets:
        service["taskSets"] = [{"id": f"ts-{i}", "networkConfiguration": {"awsvpcConfiguration": {
            "subnets": ["subnet-1"], "securityGroups": g}}} for i, g in enumerate(task_sets)]
    return service


def test_ecs_service_at_zero_tasks_keeps_its_groups():
    cluster = f"arn:aws:ecs:us-east-1:{ACCOUNT_ID}:cluster/c1"
    services = [_ecs_service(f"arn:aws:ecs:us-east-1:{ACCOUNT_ID}:service/c1/s{i}", [f"sg-s{i}"]) for i in range(11)]
    services.append(_ecs_service(f"arn:aws:ecs:us-east-1:{ACCOUNT_ID}:service/c1/old", None,
                                 deployments=[["sg-deploy"]], task_sets=[["sg-taskset"]]))
    services.append(_ecs_service(f"arn:aws:ecs:us-east-1:{ACCOUNT_ID}:service/c1/bridge"))   # no awsvpc
    groups = [_group(f"sg-s{i}") for i in range(11)] + [_group("sg-deploy"), _group("sg-taskset"), _group("sg-lone")]
    assert _ids(groups, ecs={cluster: services}) == ["sg-lone"]


def _ecs_failure(reason):
    cluster = f"arn:aws:ecs:us-east-1:{ACCOUNT_ID}:cluster/c1"
    arn = f"arn:aws:ecs:us-east-1:{ACCOUNT_ID}:service/c1/s1"

    def configure(aws):
        stub = aws.stub("ecs")
        stub.add_response("list_clusters", {"clusterArns": [cluster]}, {})
        stub.add_response("list_services", {"serviceArns": [arn]}, {"cluster": cluster})
        stub.add_response("describe_services", {"services": [], "failures": [{"arn": arn, "reason": reason}]},
                          {"cluster": cluster, "services": [arn]})
    return configure


def test_ecs_service_deleted_meanwhile_is_skipped():
    def configure(aws):
        _ecs_failure("MISSING")(aws)
        _stub_rest_after_ecs(aws)
    findings, _ = _sg003([_group("sg-lone")], configure=configure, stop_after="lambda")
    assert [f.resource_id for f in findings] == ["sg-lone"]


def test_ecs_other_failure_reports_nothing():
    findings, errors = _sg003([_group("sg-lone")], configure=_ecs_failure("ACCESS_DENIED"), stop_after="lambda",
                              allow_errors=True)
    assert findings == [] and len(errors) == 1 and "ACCESS_DENIED" in errors[0]


def _stub_rest_after_ecs(aws):
    aws.stub("rds").add_response("describe_db_instances", {"DBInstances": []}, {})
    aws.stub("rds").add_response("describe_db_clusters", {"DBClusters": []}, {})
    aws.stub("redshift").add_response("describe_clusters", {"Clusters": []}, {})
    aws.stub("eks").add_response("list_clusters", {"clusters": []}, {})
    aws.stub("sagemaker").add_response("list_notebook_instances", {"NotebookInstances": []}, {})
    aws.stub("sagemaker").add_response("list_domains", {"Domains": []}, {})


def test_ecs_cluster_deleted_meanwhile_is_skipped():
    def configure(aws):
        stub = aws.stub("ecs")
        stub.add_response("list_clusters", {"clusterArns": ["arn:aws:ecs:us-east-1:1:cluster/gone"]}, {})
        stub.add_client_error("list_services", "ClusterNotFoundException", "gone",
                              expected_params={"cluster": "arn:aws:ecs:us-east-1:1:cluster/gone"})
        _stub_rest_after_ecs(aws)
    assert _ids([_group("sg-lone")], configure=configure, stop_after="lambda") == ["sg-lone"]


def test_databases_keep_their_groups():
    """A stopped RDS / DocumentDB / Neptune instance or cluster, a cluster without instances,
    a paused Redshift cluster."""
    groups = [_group(g) for g in ("sg-db", "sg-aurora", "sg-redshift", "sg-lone")]
    instances = [{"DBInstanceIdentifier": "db1", "DBInstanceStatus": "stopped",
                  "VpcSecurityGroups": [{"VpcSecurityGroupId": "sg-db", "Status": "active"}]}]
    clusters = [{"DBClusterIdentifier": "c1", "Engine": "docdb",
                 "VpcSecurityGroups": [{"VpcSecurityGroupId": "sg-aurora", "Status": "active"}]}]
    redshift = [{"ClusterIdentifier": "r1", "ClusterStatus": "paused",
                 "VpcSecurityGroups": [{"VpcSecurityGroupId": "sg-redshift", "Status": "active"}]}]
    assert _ids(groups, db_instances=instances, db_clusters=clusters, redshift=redshift) == ["sg-lone"]


def test_eks_cluster_and_node_groups_keep_their_groups():
    groups = [_group(g) for g in ("sg-extra", "sg-cluster", "sg-source", "sg-remote", "sg-lone")]
    cluster = {"name": "k", "resourcesVpcConfig": {"securityGroupIds": ["sg-extra"],
                                                   "clusterSecurityGroupId": "sg-cluster"}}
    nodegroups = [{"nodegroupName": "ng", "remoteAccess": {"ec2SshKey": "k", "sourceSecurityGroups": ["sg-source"]},
                   "resources": {"remoteAccessSecurityGroup": "sg-remote"}},
                  {"nodegroupName": "plain"}]
    assert _ids(groups, eks={"k": (cluster, nodegroups)}) == ["sg-lone"]


def test_eks_cluster_without_vpc_details():
    assert _ids([_group("sg-lone")], eks={"k": ({"name": "k"}, [])}) == ["sg-lone"]


def test_sagemaker_stopped_notebook_and_domain_keep_their_groups():
    groups = [_group(g) for g in ("sg-nb", "sg-user", "sg-space", "sg-boundary", "sg-lone")]
    domains = {"d-1": {"DefaultUserSettings": {"SecurityGroups": ["sg-user"]},
                       "DefaultSpaceSettings": {"SecurityGroups": ["sg-space"]},
                       "SecurityGroupIdForDomainBoundary": "sg-boundary"},
               "d-2": {}}
    assert _ids(groups, notebooks={"nb": ["sg-nb"], "nb2": []}, domains=domains) == ["sg-lone"]


def test_sagemaker_notebook_deleted_meanwhile_is_skipped():
    def configure(aws):
        stub = aws.stub("sagemaker")
        stub.add_response("list_notebook_instances", {"NotebookInstances": [
            {"NotebookInstanceName": "gone", "NotebookInstanceArn": "arn:aws:sagemaker:us-east-1:1:notebook-instance/gone"}]},
            {})
        stub.add_client_error("describe_notebook_instance", "ResourceNotFound", "gone",
                              expected_params={"NotebookInstanceName": "gone"})
        stub.add_response("list_domains", {"Domains": [{"DomainId": "d-gone"}]}, {})
        stub.add_client_error("describe_domain", "ResourceNotFound", "gone", expected_params={"DomainId": "d-gone"})
    assert _ids([_group("sg-lone")], configure=configure, stop_after="eks") == ["sg-lone"]


def test_eks_cluster_and_node_group_deleted_meanwhile_are_skipped():
    def configure(aws):
        stub = aws.stub("eks")
        stub.add_response("list_clusters", {"clusters": ["gone", "k"]}, {})
        stub.add_client_error("describe_cluster", "ResourceNotFoundException", "gone", expected_params={"name": "gone"})
        stub.add_response("describe_cluster", {"cluster": {"name": "k"}}, {"name": "k"})
        stub.add_response("list_nodegroups", {"nodegroups": ["ng-gone", "ng"]}, {"clusterName": "k"})
        stub.add_client_error("describe_nodegroup", "ResourceNotFoundException", "gone",
                              expected_params={"clusterName": "k", "nodegroupName": "ng-gone"})
        stub.add_response("describe_nodegroup", {"nodegroup": {
            "nodegroupName": "ng", "remoteAccess": {"sourceSecurityGroups": ["sg-source"]}}},
            {"clusterName": "k", "nodegroupName": "ng"})
        aws.stub("sagemaker").add_response("list_notebook_instances", {"NotebookInstances": []}, {})
        aws.stub("sagemaker").add_response("list_domains", {"Domains": []}, {})
    assert _ids([_group("sg-source"), _group("sg-lone")], configure=configure, stop_after="redshift") == ["sg-lone"]


@pytest.mark.parametrize("service,operation,code", [
    ("lambda", "list_functions", "AccessDeniedException"),
    ("lambda", "list_functions", "ServiceException"),
    ("eks", "describe_cluster", "AccessDeniedException"),
    ("sagemaker", "describe_notebook_instance", "ValidationException"),
    ("sagemaker", "describe_domain", "AccessDeniedException"),
    ("eks", "describe_nodegroup", "ServerException"),
])
def test_a_failed_read_reports_no_group(service, operation, code):
    """Unknown, not unused: the check records the error (a permission error fails it, as the
    network interfaces' read does) and reports no group of the region."""
    def configure(aws):
        if service == "lambda":
            aws.stub("lambda").add_client_error("list_functions", code, "no", expected_params={"FunctionVersion": "ALL"})
        elif operation == "describe_cluster":
            aws.stub("eks").add_response("list_clusters", {"clusters": ["k"]}, {})
            aws.stub("eks").add_client_error("describe_cluster", code, "no", expected_params={"name": "k"})
        elif operation == "describe_nodegroup":
            aws.stub("eks").add_response("list_clusters", {"clusters": ["k"]}, {})
            aws.stub("eks").add_response("describe_cluster", {"cluster": {"name": "k"}}, {"name": "k"})
            aws.stub("eks").add_response("list_nodegroups", {"nodegroups": ["ng"]}, {"clusterName": "k"})
            aws.stub("eks").add_client_error("describe_nodegroup", code, "no",
                                             expected_params={"clusterName": "k", "nodegroupName": "ng"})
        elif operation == "describe_notebook_instance":
            aws.stub("sagemaker").add_response("list_notebook_instances", {"NotebookInstances": [
                {"NotebookInstanceName": "nb", "NotebookInstanceArn": "arn:aws:sagemaker:us-east-1:1:notebook-instance/nb"}]},
                {})
            aws.stub("sagemaker").add_client_error("describe_notebook_instance", code, "no",
                                                   expected_params={"NotebookInstanceName": "nb"})
        else:
            aws.stub("sagemaker").add_response("list_notebook_instances", {"NotebookInstances": []}, {})
            aws.stub("sagemaker").add_response("list_domains", {"Domains": [{"DomainId": "d-1"}]}, {})
            aws.stub("sagemaker").add_client_error("describe_domain", code, "no", expected_params={"DomainId": "d-1"})
    stop = {"lambda": None, "eks": "redshift", "sagemaker": "eks"}[service]
    kwargs = {"no_reads": True} if service == "lambda" else {"stop_after": stop}
    findings, errors = _sg003([_group("sg-lone")], configure=configure, allow_errors=True, **kwargs)
    assert findings == [] and len(errors) == 1 and code in errors[0]


def test_service_without_endpoint_in_the_region_is_skipped():
    """No SageMaker endpoint in the region (botocore's endpoint data): nothing there, the other
    groups are judged; a region that has one but did not answer reports nothing."""
    from botocore.exceptions import EndpointConnectionError
    from kosty.providers.aws.services.sg import check_security_groups as mod

    for has_endpoint, expected in ((False, ["sg-lone"]), (True, [])):
        aws = StubbedAWS()
        aws.stub("ec2").add_response("describe_security_groups", {"SecurityGroups": [_group("sg-lone")]}, {})
        aws.stub("ec2").add_response("describe_network_interfaces", {"NetworkInterfaces": []}, {})
        _stub_sources(aws, stop_after="eks")
        sm = aws.stub("sagemaker")
        calls = []

        def _fail(*args, **kwargs):
            raise EndpointConnectionError(endpoint_url="https://api.sagemaker.ap-x-1.amazonaws.com")

        def _has(session, region, service, _value=has_endpoint):
            calls.append(service)
            return _value
        with aws, patch.object(mod, "_has_endpoint", _has), \
                patch.object(sm.client, "list_notebook_instances", _fail), \
                patch.object(sm.client, "can_paginate", lambda op: False), \
                collect_contained_errors("aws-sg-003", aws.region) as errors:
            findings = mod.check_unused_security_groups(session=aws.session, region=aws.region)
        assert [f.resource_id for f in findings] == expected and calls == ["sagemaker"]
        assert bool(errors.messages) is has_endpoint


def test_no_read_when_every_group_is_in_use():
    """The configurations are read only when a group looks unused (the default group and an
    excluded one never are)."""
    groups = [_group("sg-web"), _group("sg-def", name="default"),
              dict(_group("sg-keep"), Tags=[{"Key": "keep", "Value": "yes"}])]
    from kosty.providers.aws.services.sg.check_security_groups import check_unused_security_groups
    aws = StubbedAWS()
    aws.stub("ec2").add_response("describe_security_groups", {"SecurityGroups": groups}, {})
    aws.stub("ec2").add_response("describe_network_interfaces", {"NetworkInterfaces": [
        {"NetworkInterfaceId": "eni-1", "Groups": [{"GroupId": "sg-web"}]}]}, {})
    config = MagicMock()
    config.should_exclude_by_tags.side_effect = lambda tags: any(t.get("Key") == "keep" for t in tags)
    with aws, collect_contained_errors("aws-sg-003", aws.region) as errors:
        findings = check_unused_security_groups(session=aws.session, region=aws.region, config_manager=config)
    assert findings == [] and errors.messages == []


def test_risk_names_what_is_read_and_what_is_not():
    [finding], _ = _sg003([_group("sg-lone")])
    assert finding.risk == (
        "Not attached to any network interface, nor referenced by a group in use or named in the configuration"
        " of a Lambda function, ECS service, RDS, Aurora, DocumentDB, Neptune or Redshift database, EKS cluster"
        " or node group, SageMaker notebook instance or domain: likely unused, adds confusion during audits"
        " (launch templates, launch configurations, AWS Batch compute environments, EMR, Glue connections,"
        " CodeBuild projects and other services' configurations are not read: check them before deleting it)")


def test_pair_of_unused_groups_still_named():
    groups = [_group("sg-web", ingress=["sg-db"]), _group("sg-db", ingress=["sg-web"])]
    findings, _ = _sg003(groups)
    assert [f.resource_id for f in findings] == ["sg-db", "sg-web"]
    assert findings[0].risk.endswith("(referenced by rules of unused groups: sg-web; remove those rules before"
                                     " deleting it)")
