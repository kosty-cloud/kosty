import itertools
from datetime import datetime, timedelta, timezone
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3

MAX_TRAINING_JOBS = 200


@register_check(check_id="aws-sagemaker-003", service="SageMaker", provider="aws", finding_type=FindingType.COST, description="Find training jobs not using Spot instances")
def check_no_spot_training(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag long training jobs paying full On-Demand price."""
    sm = session.client('sagemaker', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        cutoff = datetime.now(timezone.utc) - timedelta(days=30)
        # Every completed job of the window, newest first, capped so an
        # account with thousands of jobs does not issue thousands of
        # describe calls (was a hard-coded first page of 20).
        jobs = iter_items(sm, 'list_training_jobs', 'TrainingJobSummaries', CreationTimeAfter=cutoff,
                          StatusEquals='Completed', SortBy='CreationTime', SortOrder='Descending')
        for job in itertools.islice(jobs, MAX_TRAINING_JOBS):
            try:
                detail = sm.describe_training_job(TrainingJobName=job['TrainingJobName'])
                duration = detail.get('TrainingTimeInSeconds', 0)
                # Managed warm pools (KeepAlivePeriodInSeconds) cannot use Spot.
                resources = detail.get('ResourceConfig') or {}
                warm_pool = resources.get('KeepAlivePeriodInSeconds')
                # A training plan's Reserved Capacity is paid upfront and cannot
                # be cancelled: Spot would save nothing.
                training_plan = resources.get('TrainingPlanArn')
                if (not detail.get('EnableManagedSpotTraining', False) and duration > 3600 and not warm_pool
                        and not training_plan):
                    findings.append(Finding(
                        check_id="aws-sagemaker-003", service="SageMaker",
                        resource_id=job['TrainingJobName'], region=region, account_id=account_id,
                        issue=f"Training ran {duration // 3600}h without Spot",
                        severity=Severity.MEDIUM, finding_type=FindingType.COST,
                        risk="Up to 90% savings with managed Spot training",
                        arn=job.get('TrainingJobArn', ''),
                    ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
