import json
import sys
from datetime import datetime, timezone

import click

from ..core.models import PRICING_BASIS, PRICING_BASIS_LINE
from ..core.output_formats import (
    findings_to_junit, findings_to_sarif, findings_to_html, writes_file, prints_console,
)
from .utils import (
    AGE_DAYS,
    common_options,
    execute_engine_command,
    _ensure_plugins_loaded,
    service_checks_or_exit,
    _resolve_scan_params,
    _run_scan,
    check_overrides,
    _serialize_findings_csv,
    _persist_report,
    report_suffix,
    _empty_findings_csv,
    exit_with_status,
    validate_save_or_exit,
    scanned_regions_or_exit,
    _save_errors,
    not_saved_line,
    _report_account,
    shows_an_estimate,
    report_scan_errors,
    save_to_notice,
    verbose_notice,
)


def _as_one_scan(service_errors, finding_type):
    """The errors of the Bedrock and SageMaker scans, as those of one scan.

    The engine fails the checks of a scan AWS answered no check of (exit 5):
    the Bedrock checks all throttled while SageMaker answered is a partial
    scan (contained errors, exit 0) as in `kosty audit`, not an unreachable
    AWS. Per account in an organization scan.
    """
    from ..core.engine import ScanEngine, restore_contained, unanswered_accounts
    from ..core.exit_codes import NOT_SCANNED_MARKER
    answered = set()   # accounts that a service with checks answered
    for service_name, errors in service_errors:
        if not ScanEngine.select_service_checks(service_name, finding_type=finding_type):
            continue   # nothing ran: no answer
        unanswered = unanswered_accounts(errors) | {
            str(e).split(':', 1)[0] for e in errors if NOT_SCANNED_MARKER in str(e)}
        for other_name, other_errors in service_errors:
            if other_name != service_name:
                answered |= unanswered_accounts(other_errors) - unanswered
    return [e for _name, errors in service_errors for e in restore_contained(errors, answered)]


def _run_combined_ai_audit(ctx, method, output, save_to, profile, organization, region, max_workers, regions, cross_account_role, org_admin_account_id, **kwargs):
    """Run Bedrock + SageMaker through the engine, merge results, output once."""
    from ..core.models import FindingType

    cli_save_to = save_to
    session, reg_list, workers, config_manager, org, output, save_to = _resolve_scan_params(
        ctx, profile, organization, region, max_workers, regions, cross_account_role, org_admin_account_id,
        output=output, save_to=save_to
    )
    kwargs = {k: v for k, v in kwargs.items() if v is not None and v != {}}

    debug = ctx.obj.get('debug', False) if ctx.obj else False
    verbose = ctx.obj.get('verbose', False) if ctx.obj else False
    verbose_notice(verbose, output)
    save_to_notice(cli_save_to, output)
    allow_outside_cwd = bool(ctx.obj.get('allow_outside_cwd')) if ctx.obj else False
    if config_manager and config_manager.get('save_to_allow_outside', False):
        allow_outside_cwd = True

    reg_list = scanned_regions_or_exit(ctx, config_manager, reg_list)

    strict_plugins = bool(config_manager.get('strict_plugins', False)) if config_manager else False
    validate_save_or_exit(ctx, save_to, output, allow_outside_cwd, session=session)
    plugin_errors = _ensure_plugins_loaded(strict=strict_plugins, debug=debug)
    service_checks_or_exit(ctx, [name for name in ('Bedrock', 'SageMaker')
                                 if not (config_manager and config_manager.should_exclude_service(name))])

    finding_type_filter = None
    if method == 'cost_audit':
        finding_type_filter = FindingType.COST
    elif method == 'security_audit':
        finding_type_filter = FindingType.SECURITY

    all_findings = []
    accounts_scanned = None   # organization scans: the accounts actually scanned
    all_errors = [f"plugin loader: {e}" for e in plugin_errors]
    saved = True
    service_errors = []   # (service, errors) of each service scanned
    for service_name in ['Bedrock', 'SageMaker']:
        if config_manager and config_manager.should_exclude_service(service_name):
            # Documented as "completely skipped", as for `kosty ai bedrock audit`.
            print(f"\n⏭️  {service_name} is excluded by kosty.yaml (exclude.services): not scanned.")
            continue
        result = _run_scan(
            session, reg_list, workers, config_manager, org, debug=debug,
            service=service_name,
            finding_type=finding_type_filter,
            **kwargs,
        )
        aborted = [e for e in result.errors if str(e).startswith('organization:')]
        if aborted:
            # The organization scan never started (the same for every service):
            # no (empty) report, as for the other commands. The scanner printed
            # a failed validation's cause; "no account to scan" is said here.
            report_scan_errors(list(result.errors), debug)
            # with the errors of the services scanned before (Bedrock's AccessDenied: 4 over 5)
            exit_with_status(ctx, all_errors + _as_one_scan(service_errors, finding_type_filter)
                             + list(result.errors), plugin_errors=plugin_errors)
            return
        accounts_scanned = getattr(result, 'accounts_scanned', accounts_scanned)
        # exclude.arns before the per-service count (the total was filtered,
        # the per-service lines were not: "SageMaker 4" + "Bedrock 3" = "Total 4")
        kept = [f for f in result.findings
                if not (config_manager and f.arn and config_manager.should_exclude_arn(f.arn))]
        print(f"\n🤖 {service_name} Audit: {len(kept)} issues")
        all_findings.extend(kept)
        service_errors.append((service_name, list(result.errors)))
    all_errors.extend(_as_one_scan(service_errors, finding_type_filter))

    # Accounts not scanned are named once (console and report), not once per service.
    all_errors = list(dict.fromkeys(all_errors))
    report_scan_errors(all_errors, debug)

    total = len(all_findings)
    items = [f.to_dict() for f in all_findings]

    if prints_console(output):
        if total > 0:
            print(f"\n{'─' * 50}")
            priced = False
            for item in items:
                sev_icon = {'critical': '🔴', 'high': '🟠', 'medium': '🟡', 'low': '🔵'}.get(item.get('severity', ''), '⚪')
                lines = [f"  {sev_icon} [{item.get('Service')}] {item.get('Issue')}",
                         f"     Resource: {item.get('ResourceId', '')} ({item.get('Region', '')})"]
                if verbose:
                    if item.get('Risk'):
                        lines.append(f"     Risk: {item['Risk']}")
                    if item.get('ARN'):
                        lines.append(f"     ARN: {item['ARN']}")
                    savings = item.get('monthly_savings') or item.get('MonthlySavings')
                    if savings:
                        lines.append(f"     Savings: ${savings:.2f}/mo")
                    if item.get('check'):
                        lines.append(f"     Check: {item['check']}")
                for line in lines:
                    print(line)
                # as the per-service console: with a dollar estimate shown (an issue text's
                # "($0.40/mo)" without --verbose too)
                priced = priced or shows_an_estimate(item, lines)
            if priced:
                print(PRICING_BASIS_LINE)   # us-east-1 prices, whatever the region

    timestamp = datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')
    first = 1   # the suffix the JSON got: the CSV of this run tries it first
    account_id = (_report_account(items, bool(org.get('organization')), session)
                  if writes_file(output) else None)
    if output in ['json', 'all']:
        filename = f"kosty_ai_{account_id}_{timestamp}.json"
        # AI report shape is preserved (method + results keyed by account);
        # each finding goes under its own account (org scans used to file
        # everything under the first finding's account).
        by_account = {}
        for item in items:
            by_account.setdefault(item.get('AccountId') or 'unknown', []).append(item)
        report = {'scan_timestamp': datetime.now(timezone.utc).isoformat(), 'method': f'ai_{method}', 'total_issues': total,
                  'results': by_account or ({} if account_id in ('org', 'unknown') else {account_id: []}),
                  'summary': {'total_issues': total, 'accounts_with_findings': len(by_account),
                              # accounts scanned (the dashboard's account count)
                              'total_accounts': (accounts_scanned if org.get('organization')
                                                 else (1 if account_id not in (None, 'unknown') else 0))},
                  'errors': [str(e) for e in all_errors],
                  # what the monthly_savings figures are (models.PRICING_BASIS)
                  'pricing_basis': PRICING_BASIS}
        content = json.dumps(report, indent=2, default=str)
        try:
            dest = _persist_report(content, filename, save_to, 'json', allow_outside_cwd, session=session)
            first = report_suffix(filename, dest)   # the CSV of this run tries the JSON's suffix first
            print(f"\n📄 AI audit JSON report saved: {dest}")
        except _save_errors() as e:
            print(not_saved_line('JSON', e), file=sys.stderr)
            saved = False

    if output in ['csv', 'all']:
        filename = f"kosty_ai_{account_id}_{timestamp}.csv"
        content = _serialize_findings_csv(items) if items else _empty_findings_csv()
        try:
            dest = _persist_report(content, filename, save_to, 'csv', allow_outside_cwd, session=session,
                                   **({'first': first} if first != 1 else {}))
            print(f"📊 AI audit CSV report saved: {dest}")
        except _save_errors() as e:
            print(not_saved_line('CSV', e), file=sys.stderr)
            saved = False

    if output == 'junit':   # additive, explicit — never implied by 'all'
        filename = f"kosty_ai_{account_id}_{timestamp}.xml"
        content = findings_to_junit(items, datetime.now(timezone.utc))
        try:
            dest = _persist_report(content, filename, save_to, 'junit', allow_outside_cwd, session=session)
            print(f"🧪 AI audit JUnit report saved: {dest}")
        except _save_errors() as e:
            print(not_saved_line('JUnit', e), file=sys.stderr)
            saved = False

    if output == 'sarif':   # additive, explicit — never implied by 'all'
        filename = f"kosty_ai_{account_id}_{timestamp}.sarif"
        content = findings_to_sarif(items, datetime.now(timezone.utc))
        try:
            dest = _persist_report(content, filename, save_to, 'sarif', allow_outside_cwd, session=session)
            print(f"🛡️  AI audit SARIF report saved: {dest}")
        except _save_errors() as e:
            print(not_saved_line('SARIF', e), file=sys.stderr)
            saved = False

    if output == 'html':   # additive, explicit — never implied by 'all'
        filename = f"kosty_ai_{account_id}_{timestamp}.html"
        content = findings_to_html(items, datetime.now(timezone.utc))
        try:
            dest = _persist_report(content, filename, save_to, 'html', allow_outside_cwd, session=session)
            print(f"📑 AI audit HTML report saved: {dest}")
        except _save_errors() as e:
            print(not_saved_line('HTML', e), file=sys.stderr)
            saved = False

    print(f"\n🎯 AI Audit Total: {total} issues (Bedrock + SageMaker)"
          + ((" — incomplete: the plugin loader refused every plugin"
              if any('Refused all plugins' in str(e) for e in plugin_errors)
              else f" — {len(plugin_errors)} plugin loader error(s) (see ❌ above)") if plugin_errors else ""))
    exit_with_status(ctx, all_errors, plugin_errors=plugin_errors, saved=saved)


@click.group(name='ai')
@click.pass_context
def ai_audit(ctx):
    """AI/ML audit — Bedrock + SageMaker cost & security"""
    pass


# --- Top-level ai commands (runs both services) ---

@ai_audit.command('audit')
@click.option('--days', default=None, type=AGE_DAYS, help='Days threshold for idle SageMaker endpoints (default: 7) (1-36500; a CloudWatch window above 455 days uses 455)')
@common_options
@click.pass_context
def ai_full_audit(ctx, days, profile, organization, region, max_workers, regions, output, save_to, cross_account_role, org_admin_account_id):
    """Run full AI audit (Bedrock + SageMaker)"""
    _run_combined_ai_audit(ctx, 'audit', output, save_to, profile, organization, region, max_workers, regions, cross_account_role, org_admin_account_id,
                           check_overrides=check_overrides({'aws-sagemaker-001': {'days': days}}))


@ai_audit.command('cost-audit')
@click.option('--days', default=None, type=AGE_DAYS, help='Days threshold for idle SageMaker endpoints (default: 7) (1-36500; a CloudWatch window above 455 days uses 455)')
@common_options
@click.pass_context
def ai_cost_audit(ctx, days, profile, organization, region, max_workers, regions, output, save_to, cross_account_role, org_admin_account_id):
    """Run AI cost audit (Bedrock + SageMaker)"""
    _run_combined_ai_audit(ctx, 'cost_audit', output, save_to, profile, organization, region, max_workers, regions, cross_account_role, org_admin_account_id,
                           check_overrides=check_overrides({'aws-sagemaker-001': {'days': days}}))


@ai_audit.command('security-audit')
@common_options
@click.pass_context
def ai_security_audit(ctx, profile, organization, region, max_workers, regions, output, save_to, cross_account_role, org_admin_account_id):
    """Run AI security audit (Bedrock + SageMaker)"""
    _run_combined_ai_audit(ctx, 'security_audit', output, save_to, profile, organization, region, max_workers, regions, cross_account_role, org_admin_account_id)


# --- Bedrock subgroup ---

@ai_audit.group()
@click.pass_context
def bedrock(ctx):
    """Bedrock audit commands"""
    pass


@bedrock.command('audit')
@common_options
@click.pass_context
def bedrock_audit(ctx, profile, organization, region, max_workers, regions, output, save_to, cross_account_role, org_admin_account_id):
    """Run full Bedrock audit"""
    execute_engine_command(ctx, 'Bedrock', 'audit', output, organization, region, max_workers, regions, cross_account_role, org_admin_account_id, save_to, profile)


@bedrock.command('cost-audit')
@common_options
@click.pass_context
def bedrock_cost(ctx, profile, organization, region, max_workers, regions, output, save_to, cross_account_role, org_admin_account_id):
    """Run Bedrock cost audit"""
    execute_engine_command(ctx, 'Bedrock', 'cost_audit', output, organization, region, max_workers, regions, cross_account_role, org_admin_account_id, save_to, profile)


@bedrock.command('security-audit')
@common_options
@click.pass_context
def bedrock_security(ctx, profile, organization, region, max_workers, regions, output, save_to, cross_account_role, org_admin_account_id):
    """Run Bedrock security audit"""
    execute_engine_command(ctx, 'Bedrock', 'security_audit', output, organization, region, max_workers, regions, cross_account_role, org_admin_account_id, save_to, profile)


@bedrock.command('check-no-logging')
@common_options
@click.pass_context
def bedrock_check_logging(ctx, profile, organization, region, max_workers, regions, output, save_to, cross_account_role, org_admin_account_id):
    """Check if Bedrock invocation logging is enabled"""
    execute_engine_command(ctx, 'Bedrock', None, output, organization, region, max_workers, regions, cross_account_role, org_admin_account_id, save_to, profile, check_id='aws-bedrock-001')


@bedrock.command('check-no-budget-limits')
@common_options
@click.pass_context
def bedrock_check_budget(ctx, profile, organization, region, max_workers, regions, output, save_to, cross_account_role, org_admin_account_id):
    """Check if AWS Budget exists for Bedrock spend"""
    execute_engine_command(ctx, 'Bedrock', None, output, organization, region, max_workers, regions, cross_account_role, org_admin_account_id, save_to, profile, check_id='aws-bedrock-002')


@bedrock.command('check-no-guardrails')
@common_options
@click.pass_context
def bedrock_check_guardrails(ctx, profile, organization, region, max_workers, regions, output, save_to, cross_account_role, org_admin_account_id):
    """Check if Bedrock Guardrails are configured"""
    execute_engine_command(ctx, 'Bedrock', None, output, organization, region, max_workers, regions, cross_account_role, org_admin_account_id, save_to, profile, check_id='aws-bedrock-003')


@bedrock.command('check-shadow-ai')
@common_options
@click.pass_context
def bedrock_check_shadow(ctx, profile, organization, region, max_workers, regions, output, save_to, cross_account_role, org_admin_account_id):
    """Find IAM roles with AI permissions not tagged as approved"""
    execute_engine_command(ctx, 'Bedrock', None, output, organization, region, max_workers, regions, cross_account_role, org_admin_account_id, save_to, profile, check_id='aws-bedrock-004')


@bedrock.command('check-no-vpc-endpoint')
@common_options
@click.pass_context
def bedrock_check_vpc(ctx, profile, organization, region, max_workers, regions, output, save_to, cross_account_role, org_admin_account_id):
    """Check if VPC endpoint exists for Bedrock"""
    execute_engine_command(ctx, 'Bedrock', None, output, organization, region, max_workers, regions, cross_account_role, org_admin_account_id, save_to, profile, check_id='aws-bedrock-005')


@bedrock.command('check-custom-model-no-kms')
@common_options
@click.pass_context
def bedrock_check_kms(ctx, profile, organization, region, max_workers, regions, output, save_to, cross_account_role, org_admin_account_id):
    """Check if custom models are encrypted with customer-managed KMS"""
    execute_engine_command(ctx, 'Bedrock', None, output, organization, region, max_workers, regions, cross_account_role, org_admin_account_id, save_to, profile, check_id='aws-bedrock-006')


@bedrock.command('check-no-prompt-caching')
@common_options
@click.pass_context
def bedrock_check_caching(ctx, profile, organization, region, max_workers, regions, output, save_to, cross_account_role, org_admin_account_id):
    """Check if prompt caching is being used"""
    execute_engine_command(ctx, 'Bedrock', None, output, organization, region, max_workers, regions, cross_account_role, org_admin_account_id, save_to, profile, check_id='aws-bedrock-007')


@bedrock.command('check-no-inference-profiles')
@common_options
@click.pass_context
def bedrock_check_profiles(ctx, profile, organization, region, max_workers, regions, output, save_to, cross_account_role, org_admin_account_id):
    """Check if Application Inference Profiles are configured"""
    execute_engine_command(ctx, 'Bedrock', None, output, organization, region, max_workers, regions, cross_account_role, org_admin_account_id, save_to, profile, check_id='aws-bedrock-008')


@bedrock.command('check-tpm-quota')
@common_options
@click.pass_context
def bedrock_check_tpm(ctx, profile, organization, region, max_workers, regions, output, save_to, cross_account_role, org_admin_account_id):
    """Check if Bedrock TPM quota usage is above 80%"""
    execute_engine_command(ctx, 'Bedrock', None, output, organization, region, max_workers, regions, cross_account_role, org_admin_account_id, save_to, profile, check_id='aws-bedrock-009')


@bedrock.command('check-cross-account-model-access')
@common_options
@click.pass_context
def bedrock_check_cross_account(ctx, profile, organization, region, max_workers, regions, output, save_to, cross_account_role, org_admin_account_id):
    """Check S3 bucket policies on custom model training data for cross-account access"""
    execute_engine_command(ctx, 'Bedrock', None, output, organization, region, max_workers, regions, cross_account_role, org_admin_account_id, save_to, profile, check_id='aws-bedrock-010')


@bedrock.command('check-model-sizing')
@click.option('--deep', is_flag=True, help='Analyze CloudWatch Logs to detect premium Claude models used for simple tasks')
@click.option('--days', default=None, type=AGE_DAYS, help='Days of logs to analyze (default: 7) (1-36500)')
@common_options
@click.pass_context
def bedrock_check_model_sizing(ctx, deep, days, profile, organization, region, max_workers, regions, output, save_to, cross_account_role, org_admin_account_id):
    """Detect premium Claude models used for simple tasks (requires --deep)"""
    execute_engine_command(ctx, 'Bedrock', None, output, organization, region, max_workers, regions, cross_account_role, org_admin_account_id, save_to, profile, check_id='aws-bedrock-011', deep=deep, days=days)


@bedrock.command('check-batch-eligible')
@click.option('--deep', is_flag=True, help='Analyze CloudWatch Logs to detect batch-eligible workloads')
@click.option('--days', default=None, type=AGE_DAYS, help='Days of logs to analyze (default: 7) (1-36500)')
@common_options
@click.pass_context
def bedrock_check_batch(ctx, deep, days, profile, organization, region, max_workers, regions, output, save_to, cross_account_role, org_admin_account_id):
    """Detect On-Demand workloads eligible for Batch Inference API (requires --deep)"""
    execute_engine_command(ctx, 'Bedrock', None, output, organization, region, max_workers, regions, cross_account_role, org_admin_account_id, save_to, profile, check_id='aws-bedrock-012', deep=deep, days=days)


# --- SageMaker subgroup ---

@ai_audit.group()
@click.pass_context
def sagemaker(ctx):
    """SageMaker audit commands"""
    pass


@sagemaker.command('audit')
@click.option('--days', default=None, type=AGE_DAYS, help='Days threshold for idle SageMaker endpoints (default: 7) (1-36500; a CloudWatch window above 455 days uses 455)')
@common_options
@click.pass_context
def sagemaker_audit(ctx, days, profile, organization, region, max_workers, regions, output, save_to, cross_account_role, org_admin_account_id):
    """Run full SageMaker audit"""
    execute_engine_command(ctx, 'SageMaker', 'audit', output, organization, region, max_workers, regions, cross_account_role, org_admin_account_id, save_to, profile,
                           check_overrides=check_overrides({'aws-sagemaker-001': {'days': days}}))


@sagemaker.command('cost-audit')
@click.option('--days', default=None, type=AGE_DAYS, help='Days threshold for idle SageMaker endpoints (default: 7) (1-36500; a CloudWatch window above 455 days uses 455)')
@common_options
@click.pass_context
def sagemaker_cost(ctx, days, profile, organization, region, max_workers, regions, output, save_to, cross_account_role, org_admin_account_id):
    """Run SageMaker cost audit"""
    execute_engine_command(ctx, 'SageMaker', 'cost_audit', output, organization, region, max_workers, regions, cross_account_role, org_admin_account_id, save_to, profile,
                           check_overrides=check_overrides({'aws-sagemaker-001': {'days': days}}))


@sagemaker.command('security-audit')
@common_options
@click.pass_context
def sagemaker_security(ctx, profile, organization, region, max_workers, regions, output, save_to, cross_account_role, org_admin_account_id):
    """Run SageMaker security audit"""
    execute_engine_command(ctx, 'SageMaker', 'security_audit', output, organization, region, max_workers, regions, cross_account_role, org_admin_account_id, save_to, profile)


@sagemaker.command('check-idle-endpoints')
@click.option('--days', default=None, type=AGE_DAYS, help='Days threshold for idle SageMaker endpoints (default: 7) (1-36500; a CloudWatch window above 455 days uses 455)')
@common_options
@click.pass_context
def sagemaker_check_idle(ctx, days, profile, organization, region, max_workers, regions, output, save_to, cross_account_role, org_admin_account_id):
    """Find endpoints with zero invocations"""
    execute_engine_command(ctx, 'SageMaker', None, output, organization, region, max_workers, regions, cross_account_role, org_admin_account_id, save_to, profile, check_id='aws-sagemaker-001', days=days)


@sagemaker.command('check-zombie-notebooks')
@common_options
@click.pass_context
def sagemaker_check_notebooks(ctx, profile, organization, region, max_workers, regions, output, save_to, cross_account_role, org_admin_account_id):
    """Find running notebook instances"""
    execute_engine_command(ctx, 'SageMaker', None, output, organization, region, max_workers, regions, cross_account_role, org_admin_account_id, save_to, profile, check_id='aws-sagemaker-002')


@sagemaker.command('check-no-spot-training')
@common_options
@click.pass_context
def sagemaker_check_spot(ctx, profile, organization, region, max_workers, regions, output, save_to, cross_account_role, org_admin_account_id):
    """Find training jobs not using Spot instances"""
    execute_engine_command(ctx, 'SageMaker', None, output, organization, region, max_workers, regions, cross_account_role, org_admin_account_id, save_to, profile, check_id='aws-sagemaker-003')


@sagemaker.command('check-no-checkpointing')
@common_options
@click.pass_context
def sagemaker_check_checkpoint(ctx, profile, organization, region, max_workers, regions, output, save_to, cross_account_role, org_admin_account_id):
    """Find Spot training jobs without checkpointing"""
    execute_engine_command(ctx, 'SageMaker', None, output, organization, region, max_workers, regions, cross_account_role, org_admin_account_id, save_to, profile, check_id='aws-sagemaker-004')


@sagemaker.command('check-no-vpc-endpoint')
@common_options
@click.pass_context
def sagemaker_check_vpc(ctx, profile, organization, region, max_workers, regions, output, save_to, cross_account_role, org_admin_account_id):
    """Check if VPC endpoint exists for SageMaker"""
    execute_engine_command(ctx, 'SageMaker', None, output, organization, region, max_workers, regions, cross_account_role, org_admin_account_id, save_to, profile, check_id='aws-sagemaker-005')


@sagemaker.command('check-notebook-direct-internet')
@common_options
@click.pass_context
def sagemaker_check_internet(ctx, profile, organization, region, max_workers, regions, output, save_to, cross_account_role, org_admin_account_id):
    """Find notebooks with direct internet access"""
    execute_engine_command(ctx, 'SageMaker', None, output, organization, region, max_workers, regions, cross_account_role, org_admin_account_id, save_to, profile, check_id='aws-sagemaker-006')


@sagemaker.command('check-notebook-root-access')
@common_options
@click.pass_context
def sagemaker_check_root(ctx, profile, organization, region, max_workers, regions, output, save_to, cross_account_role, org_admin_account_id):
    """Find notebooks with root access enabled"""
    execute_engine_command(ctx, 'SageMaker', None, output, organization, region, max_workers, regions, cross_account_role, org_admin_account_id, save_to, profile, check_id='aws-sagemaker-007')


@sagemaker.command('check-no-inference-components')
@common_options
@click.pass_context
def sagemaker_check_ic(ctx, profile, organization, region, max_workers, regions, output, save_to, cross_account_role, org_admin_account_id):
    """Find GPU endpoints not using Inference Components (multi-model packing)"""
    execute_engine_command(ctx, 'SageMaker', None, output, organization, region, max_workers, regions, cross_account_role, org_admin_account_id, save_to, profile, check_id='aws-sagemaker-008')
