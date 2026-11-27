"""Shared utilities for all CLI service commands.

The key entry point here is execute_engine_command(), which every service
command calls. It handles config resolution, plugin loading, check selection,
execution, and output in one place so individual command files stay thin.
"""

import click
import json
import os
from datetime import datetime
from ..core.config import ConfigManager, DEFAULT_MAX_WORKERS


def _debug_callback(ctx, param, value):
    """Store debug flag in ctx.obj so execute_engine_command can read it
    without requiring every command function to forward it explicitly.
    """
    if ctx.obj is None:
        ctx.obj = {}
    ctx.obj['debug'] = value
    return value


def _verbose_callback(ctx, param, value):
    """Store verbose flag in ctx.obj so execute_engine_command can read it
    without requiring every command function to forward it explicitly.
    """
    if ctx.obj is None:
        ctx.obj = {}
    ctx.obj['verbose'] = value
    return value


def _allow_outside_cwd_callback(ctx, param, value):
    """Store the save-to opt-out in ctx.obj so execute_engine_command can read
    it without requiring every service command to forward it explicitly.
    """
    if ctx.obj is None:
        ctx.obj = {}
    ctx.obj['allow_outside_cwd'] = value
    return value


def common_options(f):
    """Decorator that attaches the standard scan options to any Click command.

    Applied to every service command so the option set stays consistent
    across all 30+ commands without repeating the definitions.
    """
    f = click.option('--profile', help='Configuration profile to use')(f)
    f = click.option('--output', default='console', type=click.Choice(['console', 'json', 'csv']), help='Output format')(f)
    f = click.option('--save-to', help='Save output to S3 (s3://bucket/path) or local path (/path/to/file)')(f)
    f = click.option('--allow-outside-cwd', is_flag=True, expose_value=False,
                     callback=_allow_outside_cwd_callback, is_eager=False,
                     help='Permit --save-to local paths outside the current working directory')(f)
    f = click.option('--regions', help='Comma-separated list of regions (e.g., us-east-1,eu-west-1)')(f)
    f = click.option('--max-workers', default=DEFAULT_MAX_WORKERS, help='Maximum number of worker threads')(f)
    f = click.option('--region', help='AWS region to scan')(f)
    f = click.option('--organization', is_flag=True, help='Scan entire AWS organization')(f)
    f = click.option('--cross-account-role', default='OrganizationAccountAccessRole', help='Role name for cross-account access')(f)
    f = click.option('--org-admin-account-id', help='Organization admin account ID (if different from current account)')(f)
    f = click.option('--verbose', is_flag=True, expose_value=False, callback=_verbose_callback, is_eager=False,
                     help='Show full finding details (ARN, risk, savings, check ID)')(f)
    f = click.option('--debug', is_flag=True, expose_value=False, callback=_debug_callback, is_eager=False,
                     help='Print check execution details, errors, and timing to stderr')(f)
    return f

def _resolve_scan_params(ctx, profile, organization, region, max_workers, regions, cross_account_role, org_admin_account_id):
    """Resolve session, region list, worker count and org settings from CLI args + config.

    Config file values are the baseline; CLI args take priority.
    Falls back to a plain boto3.Session() with the CLI-provided region
    if config loading fails (e.g. malformed kosty.yaml).

    Returns:
        (session, regions, max_workers, config_manager, org) where org is a
        dict with organization, cross_account_role and org_admin_account_id.
    """
    import boto3
    profile_name = profile or ctx.obj.get('profile', 'default')
    try:
        config_manager = ConfigManager(
            config_file=ctx.obj.get('config_file'),
            profile=profile_name
        )
        session = config_manager.get_aws_session()
        final = config_manager.merge_with_cli_args({
            'organization': organization, 'region': region, 'regions': regions,
            'max_workers': max_workers, 'cross_account_role': cross_account_role,
            'org_admin_account_id': org_admin_account_id
        })
        if final.get('regions'):
            reg_list = [r.strip() for r in final['regions'].split(',')] if isinstance(final['regions'], str) else final['regions']
        elif final.get('region'):
            reg_list = [final['region']]
        else:
            reg_list = ['us-east-1']
        org = {
            'organization': bool(final.get('organization', False)),
            'cross_account_role': final.get('cross_account_role') or 'OrganizationAccountAccessRole',
            'org_admin_account_id': final.get('org_admin_account_id'),
        }
        return session, reg_list, final.get('max_workers', DEFAULT_MAX_WORKERS), config_manager, org
    except Exception:
        if regions:
            reg_list = [r.strip() for r in regions.split(',')]
        elif region:
            reg_list = [region]
        elif ctx.obj.get('region'):
            reg_list = [ctx.obj['region']]
        else:
            reg_list = ['us-east-1']
        org = {
            'organization': bool(organization),
            'cross_account_role': cross_account_role or 'OrganizationAccountAccessRole',
            'org_admin_account_id': org_admin_account_id,
        }
        return boto3.Session(), reg_list, max_workers or ctx.obj.get('max_workers', DEFAULT_MAX_WORKERS), None, org


def _run_scan(session, reg_list, workers, config_manager, org, debug=False, **run_kwargs):
    """Run ScanEngine.run_service for the current account, or every member account.

    With org['organization'] set, the scan goes through
    EngineScanner.run_service_across_organization, the same validation,
    account listing, exclusions and AssumeRole path as `kosty audit
    --organization`. Otherwise it runs once on the given session.
    """
    import asyncio
    if org.get('organization'):
        from ..core.engine_scanner import EngineScanner
        scanner = EngineScanner(
            True, reg_list, workers,
            org.get('cross_account_role') or 'OrganizationAccountAccessRole',
            org.get('org_admin_account_id'),
            config_manager=config_manager,
            session=session,
            debug=debug,
        )
        return asyncio.run(scanner.run_service_across_organization(**run_kwargs))

    from ..core.engine import ScanEngine
    engine = ScanEngine(max_workers=workers)
    return engine.run_service(session, reg_list, config_manager=config_manager,
                              debug=debug, **run_kwargs)


def execute_engine_command(ctx, service_name, method, output, organization, region,
                           max_workers, regions, cross_account_role=None,
                           org_admin_account_id=None, save_to=None, profile=None,
                           check_id=None, allow_outside_cwd=False, **kwargs):
    """Resolve config, select checks, run them through the engine, and display.

    Per-service commands run through the SAME ScanEngine path as `kosty audit`
    (ScanEngine.run_service): they inherit the global/regional split (global
    checks like IAM/S3 run once, not once per region) and error routing into
    ScanResult.errors, and persist via StorageManager so --save-to s3:// works.
    """
    import sys
    verbose = ctx.obj.get('verbose', False) if ctx.obj else False
    debug = ctx.obj.get('debug', False) if ctx.obj else False
    if ctx.obj and ctx.obj.get('allow_outside_cwd'):
        allow_outside_cwd = True
    from ..core.models import FindingType

    session, reg_list, workers, config_manager, org = _resolve_scan_params(
        ctx, profile, organization, region, max_workers, regions,
        cross_account_role, org_admin_account_id
    )

    # The opt-out is enabled by either the CLI flag or the config key.
    if config_manager and config_manager.get('save_to_allow_outside', False):
        allow_outside_cwd = True

    if config_manager:
        reg_list = [r for r in reg_list if not config_manager.should_exclude_region(r)]

    strict_plugins = bool(config_manager.get('strict_plugins', False)) if config_manager else False
    _ensure_plugins_loaded(strict=strict_plugins, debug=debug)

    finding_type = None
    if method == 'cost_audit':
        finding_type = FindingType.COST
    elif method == 'security_audit':
        finding_type = FindingType.SECURITY

    if debug:
        print(
            f"[DEBUG] service={service_name} method={method or check_id}"
            f" regions={reg_list} workers={workers}"
            f" organization={org['organization']}",
            file=sys.stderr,
        )

    result = _run_scan(
        session, reg_list, workers, config_manager, org, debug=debug,
        service=service_name if not check_id else None,
        check_id=check_id,
        finding_type=finding_type,
        **kwargs,
    )

    if result.errors:
        print(
            f"\n⚠️  {len(result.errors)} check(s) could not complete or returned partial"
            f" results (e.g. missing permissions); re-run with --debug for per-check details.",
            file=sys.stderr,
        )
        if debug:
            for err in result.errors:
                print(f"[DEBUG]   ✗ {err}", file=sys.stderr)

    findings = result.findings
    if config_manager:
        findings = [
            f for f in findings
            if not (f.arn and config_manager.should_exclude_arn(f.arn))
        ]

    _output_findings(findings, service_name, output, save_to, verbose=verbose,
                     allow_outside_cwd=allow_outside_cwd)


def _ensure_plugins_loaded(strict: bool = False, debug: bool = False):
    """Load native plugins if not already loaded.

    Args:
        strict: Refuse plugins absent from the manifest (opt-in fail-closed).
        debug: Forward per-module load output to stderr.

    Loader warnings and registry warnings are routed to stderr so they
    surface outside --debug.
    """
    import sys
    from ..core.registry import registry
    if registry.count > 0:
        return
    from ..core.loader import PluginLoader
    loader = PluginLoader()
    plugins_dir = os.path.join(os.path.dirname(__file__), '..', 'providers', 'aws', 'services')
    plugins_dir = os.path.abspath(plugins_dir)
    if os.path.isdir(plugins_dir):
        loader.load_directory(plugins_dir, strict=strict, debug=debug)
        for warning in loader.warnings:
            print(f"⚠️  plugin loader: {warning}", file=sys.stderr)
        for warning in registry.warnings:
            print(f"⚠️  registry: {warning}", file=sys.stderr)


_SEVERITY_ICONS = {'critical': '🔴', 'high': '🟠', 'medium': '🟡', 'low': '🔵'}


def render_finding_lines(item, service=None, verbose=False):
    """Return the console lines for a single finding dict.

    Shared by the per-service command output (_output_findings) and the
    `kosty audit --verbose` block (_print_verbose_findings) so the layout
    stays identical. When `service` is given it appears in the header; the
    detail block (ARN, savings, check id) is emitted when `verbose` is set.
    """
    icon = _SEVERITY_ICONS.get(item.get('severity', ''), '⚪')
    severity = item.get('severity', '').upper()
    issue = item.get('Issue', '')
    if service:
        lines = [f"  {icon} [{severity}] [{service.upper()}] {issue}"]
    else:
        lines = [f"  {icon} [{severity}] {issue}"]
    lines.append(f"     Resource: {item.get('ResourceId', '')} ({item.get('Region', '')})")
    if item.get('Risk'):
        lines.append(f"     Risk: {item['Risk']}")
    if verbose:
        if item.get('ARN'):
            lines.append(f"     ARN: {item['ARN']}")
        savings = item.get('monthly_savings') or item.get('MonthlySavings')
        if savings:
            lines.append(f"     Savings: ${savings:.2f}/mo")
        if item.get('check'):
            lines.append(f"     Check: {item['check']}")
    return lines


def _serialize_findings_json(items, service_name, total):
    """Return the service-shaped JSON report as a string.

    Shape is preserved from earlier releases
    ({scan_timestamp, service, total_issues, results}) so existing consumers
    and dashboards keep working; only the write mechanism moved to
    StorageManager.
    """
    report = {
        'scan_timestamp': datetime.now().isoformat(),
        'service': service_name,
        'total_issues': total,
        'results': items,
    }
    return json.dumps(report, indent=2, default=str)


def _serialize_findings_csv(items):
    """Return the flat per-finding CSV report as a string, or '' when empty."""
    import csv
    import io
    if not items:
        return ''
    from ..core.reporter import sanitize_csv_field
    fieldnames = sorted(set().union(*(item.keys() for item in items)))
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=fieldnames, extrasaction='ignore')
    writer.writeheader()
    for item in items:
        writer.writerow({k: sanitize_csv_field(v) for k, v in item.items()})
    return buf.getvalue()


def _persist_report(content, filename, save_to, file_format, allow_outside_cwd):
    """Write a serialized report through StorageManager and return the path/URL.

    StorageManager handles s3:// uploads, network-share timeouts, and local-cwd
    confinement (unless allow_outside_cwd is set). When save_to is empty the
    report is written to filename in the current directory, matching the prior
    per-service behavior.
    """
    import asyncio
    from ..core.storage import StorageManager
    return asyncio.run(
        StorageManager().save_file(
            content, filename, save_to or '', file_format,
            allow_outside_cwd=allow_outside_cwd,
        )
    )


def _output_findings(findings, service_name, output, save_to=None, verbose=False,
                     allow_outside_cwd=False):
    """Display findings in the requested format.

    File writes go through StorageManager so --save-to accepts both s3://
    URLs and local paths; local paths are confined to the current working
    directory unless allow_outside_cwd is set (CLI --allow-outside-cwd or the
    save_to_allow_outside config key).
    """
    import sys
    from ..core.exceptions import SaveLocationError
    items = [f.to_dict() for f in findings]
    total = len(items)

    if output == 'console' or output == 'all':
        if total == 0:
            print(f"\n✅ {service_name.upper()}: No issues found")
        else:
            print(f"\n🔍 {service_name.upper()}: {total} issues found")
            print("─" * 50)
            for item in items:
                for line in render_finding_lines(item, verbose=verbose):
                    print(line)

    if output in ['json', 'all']:
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        account_id = items[0].get('AccountId', 'unknown') if items else 'unknown'
        filename = f"kosty_{service_name}_{account_id}_{timestamp}.json"
        content = _serialize_findings_json(items, service_name, total)
        try:
            dest = _persist_report(content, filename, save_to, 'json', allow_outside_cwd)
        except SaveLocationError as e:
            print(f"\n❌ {e}", file=sys.stderr)
            return
        print(f"\n📄 JSON report saved: {dest}")

    if output in ['csv', 'all']:
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        account_id = items[0].get('AccountId', 'unknown') if items else 'unknown'
        filename = f"kosty_{service_name}_{account_id}_{timestamp}.csv"
        if items:
            content = _serialize_findings_csv(items)
            try:
                dest = _persist_report(content, filename, save_to, 'csv', allow_outside_cwd)
            except SaveLocationError as e:
                print(f"\n❌ {e}", file=sys.stderr)
                return
            print(f"📊 CSV report saved: {dest}")