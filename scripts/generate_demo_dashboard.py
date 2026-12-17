#!/usr/bin/env python3
"""Generate the two demo JSON reports consumed by the web dashboard.

This script is fully offline: it makes no AWS calls, imports no boto3, and does
not import the kosty package. It builds in-memory finding dicts that match the
exact shape produced by ``kosty.core.models.Finding.to_dict`` and wraps them in
the same envelope as ``kosty.core.reporter.CostOptimizationReporter.save_json_report``.

Keeping the serialization logic self-contained lets the demos have the shape of
real audit output while staying runnable in environments without network, AWS
credentials, or the heavy runtime dependencies. Severities and savings follow
what the checks emit (tests/test_regress_lot89_tests.py, lot95); issue and risk
texts follow the checks' own templates (lot99).

Output (both anonymized by construction — demo account 123456789012, generic
resource names, fixed fake ARN suffixes, fixed neutral timestamp):
    dashboard/demo_full_audit.json  — mixed cost + security scan, many services
    dashboard/demo_ai_audit.json    — AI-focused scan (Bedrock / SageMaker)

Usage:
    python scripts/generate_demo_dashboard.py
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional

# Fixed, neutral values so regenerated demos are deterministic and anonymized.
DEMO_ACCOUNT = "123456789012"
DEMO_REGION = "us-east-1"
SCAN_TIMESTAMP = "2025-01-15T10:00:00+00:00"

DASHBOARD_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "dashboard"
)


# EC2 resource id prefix -> ARN type, as kosty/providers/aws/arn_utils.py
# (kosty 3.13.1 fills these ARNs; tests/test_regress_lot85_tests_docs.py keeps
# this copy equal to derived_arn).
_DEMO_EC2_TYPES = (('i-', 'instance'), ('vol-', 'volume'), ('snap-', 'snapshot'), ('sg-', 'security-group'),
                   ('ami-', 'image'), ('eipalloc-', 'elastic-ip'), ('nat-', 'natgateway'), ('vpc-', 'vpc'),
                   ('subnet-', 'subnet'), ('eni-', 'network-interface'), ('lt-', 'launch-template'))


def demo_arn(service: str, resource_id: str, region: str) -> str:
    """The ARN kosty derives for an S3 / EC2 finding without one."""
    service = service.lower()
    if service == 's3' and resource_id != 'account-public-access-block':
        return f"arn:aws:s3:::{resource_id}"
    if service in ('ec2', 'ebs', 'eip', 'nat', 'snapshots', 'sg', 'vpc') and region not in ('', 'global'):
        for prefix, kind in _DEMO_EC2_TYPES:
            if resource_id.startswith(prefix):
                owner = '' if kind in ('snapshot', 'image') else DEMO_ACCOUNT
                return f"arn:aws:ec2:{region}:{owner}:{kind}/{resource_id}"
    return ""


def finding(
    *,
    check_id: str,
    service: str,
    resource_id: str,
    issue: str,
    severity: str,
    finding_type: str,
    risk: str = "",
    resource_name: str = "",
    arn: str = "",
    monthly_savings: float = 0.0,
    region: str = DEMO_REGION,
    details: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Build one finding dict identical to ``Finding.to_dict()`` output.

    Mirrors kosty/core/models.py: both casings for compat, ``type``/``severity``
    lowercase, ``check`` carries the check_id, cost findings carry monthly_savings.
    Global-scope checks (S3, IAM) pass region="global".
    """
    name = resource_name or resource_id
    if not arn:
        arn = demo_arn(service, resource_id, region)
    item: Dict[str, Any] = {
        "AccountId": DEMO_ACCOUNT,
        "Region": region,
        "region": region,
        "Service": service,
        "service": service,
        "ResourceId": resource_id,
        "resource_id": resource_id,
        "ResourceName": name,
        "resource_name": name,
        "ARN": arn,
        "Issue": issue,
        "type": finding_type,
        "severity": severity,
        "Risk": risk,
        "check": check_id,
        "monthly_savings": monthly_savings,
    }
    if details:
        item.update(details)
    return item


# kosty/core/models.py PRICING_BASIS (not imported: the script runs without kosty)
PRICING_BASIS = ("estimates at us-east-1 On-Demand list prices, in USD; other regions are"
                 " priced differently, and China regions bill in CNY")


def build_report(
    findings: List[Dict[str, Any]], extra_top_level: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    """Wrap a flat finding list in the save_json_report envelope.

    Matches kosty/core/reporter.py: ``results.<account>`` is a flat array and the
    ``summary`` key is always present.
    """
    total = len(findings)
    report: Dict[str, Any] = {
        "scan_timestamp": SCAN_TIMESTAMP,
        "total_issues": total,
    }
    if extra_top_level:
        report.update(extra_top_level)
    report["results"] = {DEMO_ACCOUNT: findings}
    report["summary"] = {"total_accounts": 1, "accounts_with_findings": 1 if findings else 0,
                         "total_issues": total}
    report["errors"] = []
    report["pricing_basis"] = PRICING_BASIS
    return report


def demo_full_findings() -> List[Dict[str, Any]]:
    """A rich mixed scan across many services and both finding types.

    Every cost finding carries a coherent monthly_savings. Resource names are
    generic demo placeholders, ARNs use fixed fake suffixes.
    """
    f: List[Dict[str, Any]] = []

    # --- EC2 ---
    f.append(finding(
        check_id="aws-ec2-003", service="EC2", resource_id="i-0demoaaaa1111aaaa",
        resource_name="demo-web-01", finding_type="cost", severity="high",
        monthly_savings=140.16,
        issue="Oversized (6.0% CPU, m5.2xlarge)",
        risk="Low CPU — downsize to m5.xlarge",
    ))
    f.append(finding(
        check_id="aws-ec2-003", service="EC2", resource_id="i-0demoaaaa2222aaaa",
        resource_name="demo-worker-02", finding_type="cost", severity="high",
        monthly_savings=62.05,
        issue="Oversized (11.0% CPU, c5.xlarge)",
        risk="Low CPU — downsize to c5.large",
    ))
    f.append(finding(
        check_id="aws-ec2-004", service="EC2", resource_id="i-0demoaaaa3333aaaa",
        resource_name="demo-legacy-01", finding_type="cost", severity="medium",
        monthly_savings=0.0,
        issue="Previous generation (m4.large)",
        risk="10-20% more expensive than current gen equivalent",
    ))
    f.append(finding(
        check_id="aws-ec2-005", service="EC2", resource_id="i-0demoaaaa4444aaaa",
        resource_name="demo-bastion-01", finding_type="security", severity="critical",
        issue="SSH (port 22) open to 0.0.0.0/0",
        risk="Brute force attacks (38k/day avg)",
    ))
    f.append(finding(
        check_id="aws-ec2-007", service="EC2", resource_id="i-0demoaaaa5555aaaa",
        resource_name="demo-db-host-01", finding_type="security", severity="critical",
        issue="Database port (3306) open to 0.0.0.0/0",
        risk="Unauthorized database access from internet",
    ))

    # --- EBS ---
    f.append(finding(
        check_id="aws-ebs-001", service="EBS", resource_id="vol-0demobbbb1111bbbb",
        resource_name="demo-orphan-vol-a", finding_type="cost", severity="high",
        monthly_savings=32.0,
        issue="Orphaned volume (400GB gp3)",
        risk="~$32.00/mo wasted",
    ))
    f.append(finding(
        check_id="aws-ebs-007", service="EBS", resource_id="vol-0demobbbb2222bbbb",
        resource_name="demo-lowio-vol-b", finding_type="cost", severity="medium",
        monthly_savings=0.0,
        issue="Low I/O volume (0.5 IOPS average over 7 days)",
        risk=("Little I/O: check its data is still needed. An EBS volume cannot shrink (a snapshot restores"
              " at its size or larger): to make it smaller, copy the data to a new, smaller volume. Volume"
              " of a stopped instance: see ec2-001"),
    ))
    f.append(finding(
        check_id="aws-ebs-003", service="EBS", resource_id="vol-0demobbbb3333bbbb",
        resource_name="demo-orphan-vol-c", finding_type="security", severity="critical",
        issue="Unencrypted orphaned volume",
        risk="Data remnants accessible without encryption",
    ))

    # --- S3 ---
    f.append(finding(
        check_id="aws-s3-004", service="S3", resource_id="demo-public-assets",
        resource_name="demo-public-assets", finding_type="security", severity="critical",
        region="global",
        arn="arn:aws:s3:::demo-public-assets",
        issue="Public read access via ACL",
        risk="Complete bucket contents exposed to the internet",
    ))
    f.append(finding(
        check_id="aws-s3-008", service="S3", resource_id="demo-data-lake",
        resource_name="demo-data-lake", finding_type="security", severity="medium",
        arn="arn:aws:s3:::demo-data-lake",
        issue="Access logging disabled",
        risk="Cannot audit data access patterns",
    ))

    # --- RDS ---
    f.append(finding(
        check_id="aws-rds-001", service="RDS", resource_id="demo-db-cluster",
        resource_name="demo-db-cluster", finding_type="cost", severity="high",
        monthly_savings=700.8,
        issue="Idle (2.1% CPU, no connection in 7 days, db.r5.2xlarge)",
        risk="Idle database: its whole cost is the saving",
    ))
    f.append(finding(
        check_id="aws-rds-008", service="RDS", resource_id="demo-db-public",
        resource_name="demo-db-public", finding_type="security", severity="critical",
        issue="Publicly accessible (postgres)",
        risk="Direct internet access to database",
    ))

    # --- IAM ---
    f.append(finding(
        check_id="aws-iam-005", service="IAM", resource_id="demo-ci-user",
        resource_name="demo-ci-user", finding_type="security", severity="critical",
        region="global",
        arn="arn:aws:iam::123456789012:user/demo-ci-user",
        issue="Access key 214 days old (>90d threshold)",
        risk="Stale credentials increase exposure window",
    ))
    f.append(finding(
        check_id="aws-iam-009", service="IAM", resource_id="demo-admin-policy",
        resource_name="demo-admin-policy", finding_type="security", severity="high",
        region="global",
        arn="arn:aws:iam::123456789012:policy/demo-admin-policy",
        issue="Managed policy 'demo-admin-policy' uses Action:*",
        risk="Privilege escalation risk",
    ))
    f.append(finding(
        check_id="aws-iam-006", service="IAM", resource_id="demo-old-user",
        resource_name="demo-old-user", finding_type="security", severity="high",
        region="global",
        arn="arn:aws:iam::123456789012:user/demo-old-user",
        issue="Active key unused for 90+ days",
        risk="Dormant credentials increase attack surface",
    ))

    # --- SG ---
    f.append(finding(
        check_id="aws-sg-001", service="SG", resource_id="sg-0democcc1111",
        resource_name="demo-admin-sg", finding_type="security", severity="critical",
        issue="Port 22 open to 0.0.0.0/0",
        risk="Brute force attacks from the internet",
    ))
    f.append(finding(
        check_id="aws-sg-003", service="SG", resource_id="sg-0democcc2222",
        resource_name="demo-unused-sg", finding_type="cost", severity="low",
        monthly_savings=0.0,
        issue="Security group not attached to any ENI",
        risk=("Not attached to any network interface, nor referenced by a group in use or named in the"
              " configuration of a Lambda function, ECS service, RDS, Aurora, DocumentDB, Neptune or"
              " Redshift database, EKS cluster or node group, SageMaker notebook instance or domain:"
              " likely unused, adds confusion during audits (launch templates, launch configurations,"
              " AWS Batch compute environments, EMR, Glue connections, CodeBuild projects, SageMaker user"
              " profiles, Redshift Serverless workgroups, DocumentDB elastic clusters and other services'"
              " configurations are not read: check them before deleting it)"),
        details={"note": "no direct charge; housekeeping finding"},
    ))

    # --- Load Balancer ---
    f.append(finding(
        check_id="aws-lb-001", service="LB", resource_id="demo-idle-alb",
        resource_name="demo-idle-alb", finding_type="cost", severity="high",
        monthly_savings=16.43,
        issue="No registered targets",
        risk="$16.43/mo per ALB with no traffic served",
    ))

    # --- CloudWatch ---
    f.append(finding(
        check_id="aws-cloudwatch-001", service="CloudWatch",
        resource_id="/demo/app/logs", resource_name="/demo/app/logs",
        finding_type="security", severity="medium",
        issue="No retention policy (0.8 GB stored)",
        risk="Logs grow indefinitely — cost and compliance risk",
    ))
    f.append(finding(
        check_id="aws-cloudwatch-003", service="CloudWatch",
        resource_id="Demo/App/OrdersProcessed", resource_name="Demo/App/OrdersProcessed",
        finding_type="cost", severity="low", monthly_savings=0.30,
        issue="Custom metric published but not used by any alarm",
        # a region with 14 custom metrics, 13 of them used by an alarm
        risk=("At most $0.30/mo — check dashboards before you stop publishing it. CloudWatch bills $0.30/mo"
              " per metric for the first 10,000 custom and detailed monitoring metrics of a region, $0.10 for"
              " the next 240,000, $0.05 for the next 750,000 and $0.02 beyond; this region lists 14 custom"
              " metrics published in the past 3 hours: detailed monitoring metrics and, with consolidated billing, the other accounts of an"
              " AWS Organization count in the region's tiers too, the saving may be lower; the Free Tier's 10"
              " metrics are shared by every region of the account and, with consolidated billing, every"
              " account of the AWS Organization: deleting metrics it covers saves nothing; a metric sent less"
              " often than every 3 hours is listed only within about 3 hours of one of its datapoints"),
    ))

    # --- Bedrock ---
    f.append(finding(
        check_id="aws-bedrock-003", service="Bedrock", resource_id="bedrock-guardrails",
        resource_name="Bedrock Guardrails", finding_type="security", severity="high",
        issue="No Bedrock Guardrails configured",
        risk="No protection against prompt injection or PII leakage in responses",
    ))
    f.append(finding(
        check_id="aws-bedrock-002", service="Bedrock", resource_id="bedrock-budget",
        resource_name="Bedrock Budget", finding_type="cost", severity="high",
        monthly_savings=0.0,
        issue="No AWS Budget for Bedrock spend",
        risk="Stolen API key = unlimited GenAI spend with no alert",
    ))

    # --- SageMaker ---
    f.append(finding(
        check_id="aws-sagemaker-001", service="SageMaker", resource_id="demo-sm-endpoint",
        resource_name="demo-sm-endpoint", finding_type="cost", severity="high",
        monthly_savings=0.0,
        issue="Idle endpoint (ml.g5.xlarge, 0 invocations in 7d)",
        risk="GPU instance billed 24/7 with no traffic in 7d",
    ))

    return f


def demo_ai_findings() -> List[Dict[str, Any]]:
    """An AI-focused scan (Bedrock / SageMaker), both finding types.

    Uses real check_ids and carries monthly_savings on every cost finding.
    """
    f: List[Dict[str, Any]] = []

    f.append(finding(
        check_id="aws-bedrock-002", service="Bedrock", resource_id="bedrock-budget",
        resource_name="Bedrock Budget", finding_type="cost", severity="high",
        monthly_savings=0.0,
        issue="No AWS Budget for Bedrock spend",
        risk="Stolen API key = unlimited GenAI spend with no alert",
    ))
    f.append(finding(
        check_id="aws-bedrock-007", service="Bedrock", resource_id="prompt-caching",
        resource_name="Prompt Caching", finding_type="cost", severity="info",
        monthly_savings=0.0,
        issue="4 cache-compatible models — verify caching is enabled in your app",
        risk="Up to 90% savings on repeated system prompts if caching enabled",
    ))
    f.append(finding(
        check_id="aws-bedrock-008", service="Bedrock", resource_id="inference-profiles",
        resource_name="Application Inference Profiles", finding_type="cost",
        severity="low", monthly_savings=0.0,
        issue="No Application Inference Profiles configured",
        risk="Cannot attribute token spend per team or project",
        details={"note": "enables cost attribution; no direct charge"},
    ))
    f.append(finding(
        check_id="aws-bedrock-001", service="Bedrock", resource_id="bedrock-logging",
        resource_name="Bedrock Logging", finding_type="security", severity="high",
        issue="Model invocation logging not enabled",
        risk="No audit trail — prompt injection and data leakage go undetected",
    ))
    f.append(finding(
        check_id="aws-bedrock-003", service="Bedrock", resource_id="bedrock-guardrails",
        resource_name="Bedrock Guardrails", finding_type="security", severity="high",
        issue="No Bedrock Guardrails configured",
        risk="No protection against prompt injection or PII leakage in responses",
    ))
    f.append(finding(
        check_id="aws-bedrock-004", service="Bedrock", resource_id="demo-scanner-role",
        resource_name="demo-scanner-role", finding_type="security", severity="medium",
        arn="arn:aws:iam::123456789012:role/demo-scanner-role",
        issue="IAM role with AI/ML permissions not tagged as approved project",
        risk="Potential shadow AI — untracked GenAI spend and data exposure",
    ))
    f.append(finding(
        check_id="aws-bedrock-005", service="Bedrock", resource_id="bedrock-vpc-endpoint",
        resource_name="Bedrock VPC Endpoint", finding_type="security", severity="medium",
        issue="No VPC endpoint for Bedrock runtime",
        risk="Model invocations traverse the public internet",
    ))
    f.append(finding(
        check_id="aws-sagemaker-001", service="SageMaker", resource_id="demo-sm-endpoint",
        resource_name="demo-sm-endpoint", finding_type="cost", severity="high",
        monthly_savings=0.0,
        issue="Idle endpoint (ml.g5.xlarge, 0 invocations in 7d)",
        risk="GPU instance billed 24/7 with no traffic in 7d",
    ))
    f.append(finding(
        check_id="aws-sagemaker-005", service="SageMaker",
        resource_id="sagemaker-vpc-endpoint", resource_name="SageMaker VPC Endpoint",
        finding_type="security", severity="medium",
        issue="No VPC endpoint for SageMaker API",
        risk="API calls traverse the public internet",
    ))

    return f


def write_json(path: str, data: Dict[str, Any]) -> None:
    """Write pretty-printed JSON matching the reporter's formatting."""
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
        fh.write("\n")


def main() -> None:
    full = build_report(demo_full_findings())
    ai = build_report(demo_ai_findings(), extra_top_level={"method": "ai_audit"})

    full_path = os.path.join(DASHBOARD_DIR, "demo_full_audit.json")
    ai_path = os.path.join(DASHBOARD_DIR, "demo_ai_audit.json")

    write_json(full_path, full)
    write_json(ai_path, ai)

    print(f"wrote {full_path} ({full['total_issues']} findings)")
    print(f"wrote {ai_path} ({ai['total_issues']} findings)")


if __name__ == "__main__":
    main()
