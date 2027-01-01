#!/usr/bin/env python3
import click
import asyncio
from ..core.interrupts import run_async
import os
import sys
from .. import __version__
from ..core.config import DEFAULT_MAX_WORKERS
from ..core.output_formats import (
    ALL_FORMATS, REPORT_FILE_EXTENSIONS, writes_file, prints_console,
    iter_findings, count_findings_at_or_above,
)
from .utils import (MAX_WORKERS_RANGE, account_id_option, config_save_to_or_exit, exit_with_status, implied_output,
                    explicit_option, group_args, load_config_or_exit, print_config_error, scanned_regions_or_exit,
                    save_to_notice, session_or_exit, settings_or_exit, verbose_notice, nonempty_save_to,
                    nonempty_option, not_saved_line)

from .ec2_commands import ec2
from .s3_commands import s3
from .rds_commands import rds
from .lambda_commands import lambda_func
from .ebs_commands import ebs
from .iam_commands import iam
from .eip_commands import eip
from .lb_commands import lb
from .nat_commands import nat
from .sg_commands import sg
from .cloudwatch_commands import cloudwatch
from .dynamodb_commands import dynamodb
from .route53_commands import route53
from .apigateway_commands import apigateway
from .backup_commands import backup
from .snapshots_commands import snapshots
from .waf_commands import waf
from .public_exposure_commands import public_exposure
from .cloudtrail_commands import cloudtrail
from .vpc_commands import vpc
from .guardduty_commands import guardduty
from .config_commands import awsconfig
from .secretsmanager_commands import secretsmanager
from .kms_commands import kms
from .acm_commands import acm
from .elasticache_commands import elasticache
from .sns_commands import sns
from .sqs_commands import sqs
from .ecs_commands import ecs
from .ssm_commands import ssm
from .ai_commands import ai_audit

def _tolerate_narrow_encodings():
    """Never crash on an emoji the console encoding cannot show.

    On Windows, stdout redirected to a file uses the locale code page
    (cp1252): the first emoji raised UnicodeEncodeError and the scan died.
    Unencodable characters are replaced instead.

    A UTF-8 console cannot encode a lone surrogate either: the bytes that are not UTF-8 of
    a path (a Linux directory name, HOME, the current directory: PEP 383) printed in a
    "report saved" line raised UnicodeEncodeError, a traceback. They print as \\udcff.
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            if (getattr(stream, 'encoding', '') or '').lower().replace('-', '') != 'utf8':
                stream.reconfigure(errors='replace')
            elif stream.errors == 'strict':   # (surrogateescape writes the bytes back: kept)
                stream.reconfigure(errors='backslashreplace')
        except (AttributeError, ValueError, OSError):
            pass  # not a TextIOWrapper (test runners, pipes wrapped by tools)


@click.group(invoke_without_command=True)
@click.option('--config-file', callback=nonempty_option, help='Path to configuration file (default: ./kosty.yaml or ~/.kosty/config.yaml)')
@click.option('--profile', default=None, callback=nonempty_option, help='Configuration profile to use (default: default)')
@click.option('--organization/--no-organization', default=False,
              help='Run across organization accounts (applies to the subcommand unless it sets its own)')
@click.option('--region', default=None, help='AWS region (applies to the subcommand unless it sets its own)')
@click.option('--max-workers', type=MAX_WORKERS_RANGE, default=None,
              help=f'Maximum concurrent workers, 1-200 (default: kosty.yaml, else {DEFAULT_MAX_WORKERS})')
@click.option('--all', 'run_all', is_flag=True, help='Run comprehensive scan of all services (same as `kosty audit`)')
@click.option('--output', default=None, type=click.Choice(list(ALL_FORMATS)),
              help='Output format for --all')
@click.option('--cross-account-role', default=None, callback=nonempty_option, help='Role name for cross-account access')
@click.option('--org-admin-account-id', callback=account_id_option, help='Organization admin account ID (if different from current account)')
@click.version_option(version=__version__, prog_name='Kosty')
@click.pass_context
def cli(ctx, config_file, profile, run_all, organization, region, max_workers, output, cross_account_role, org_admin_account_id):
    """Kosty - AWS Cost Optimization Tool"""
    _tolerate_narrow_encodings()
    ctx.ensure_object(dict)
    ctx.obj['config_file'] = config_file
    ctx.obj['profile'] = profile or 'default'
    ctx.obj['profile_given'] = profile is not None   # --profiles refuses an explicit one
    # Only options the user actually passed; None never overrides kosty.yaml.
    ctx.obj['group_args'] = {
        'output': output,
        'organization': explicit_option(ctx, 'organization', organization),
        'region': region,
        'max_workers': max_workers,
        'cross_account_role': cross_account_role,
        'org_admin_account_id': org_admin_account_id,
    }

    if run_all:
        if ctx.invoked_subcommand is not None:
            raise click.UsageError("--all runs the full audit; it cannot be combined with a subcommand")
        ctx.invoke(audit, output=output)
        return

    if ctx.invoked_subcommand is None:
        click.echo(ctx.get_help())


def _fail_on_exceeded(reporters, fail_on):
    """Return True and print a stderr line when any reporter has a finding at or
    above *fail_on* severity; False (and silent) otherwise or when *fail_on* is None.

    The line is informational: `exit_with_status` decides the final code, so a real
    error still outranks the threshold. Shared by the single-run and --profiles paths.
    """
    if not fail_on:
        return False
    total = sum(count_findings_at_or_above(iter_findings(r), fail_on) for r in reporters if r is not None)
    if total:
        print(f"\n❌ --fail-on {fail_on}: {total} finding(s) at or above {fail_on.upper()} severity",
              file=sys.stderr)
        return True
    return False


def _print_compliance_summary(reporters, framework, verbose=False):
    """Print a CIS/FSBP coverage summary for the findings of *reporters*.

    Findings carry their control ids (the engine attaches metadata.compliance_ids
    on mapped checks); this groups them by control for the chosen framework. The
    denominator is the controls kosty maps — the heading says so. Shared by the
    single-run and --profiles paths. Silent when *framework* is None.
    """
    if not framework:
        return
    from ..core import compliance
    findings = [item for r in reporters if r is not None for item in iter_findings(r)]
    lines = compliance.coverage_report_lines(findings, framework, verbose=verbose)
    if lines:
        print("\n" + "\n".join(lines))


def _write_baseline_or_exit(ctx, reporters, path):
    """Write every reporter's findings to *path* as a baseline file; exit 1 on failure.

    Shared by the single-run and --profiles paths — several reporters write one
    cross-account baseline (fingerprints carry the account).
    """
    from datetime import datetime, timezone
    from .. import __version__
    from ..core.baseline import build_baseline, fingerprint_of
    from ..core.output_formats import iter_findings
    findings = [item for r in reporters if r is not None for item in iter_findings(r)]
    count = len({fingerprint_of(item) for item in findings})
    content = build_baseline(findings, __version__, datetime.now(timezone.utc))
    try:
        with open(path, 'w', encoding='utf-8') as fh:
            fh.write(content)
    except OSError as exc:
        print(f"\n❌ Baseline not written to {path}: {exc}", file=sys.stderr)
        ctx.exit(1)
    print(f"\n🧾 Baseline written: {path} ({count} finding(s))")


def _write_compliance_report_or_exit(ctx, reporters, path):
    """Write a per-control compliance matrix (CIS + FSBP) for *reporters* to *path*
    as a self-contained HTML file; exit 1 on a write failure.

    Shared by the single-run and --profiles paths — one report spans every
    reporter's findings. Findings already carry their control ids (the engine
    attaches them to mapped checks), so this is a pure render, no AWS calls.
    """
    from datetime import datetime, timezone
    from ..core.output_formats import iter_findings, findings_to_compliance_html
    findings = [item for r in reporters if r is not None for item in iter_findings(r)]
    content = findings_to_compliance_html(findings, datetime.now(timezone.utc))
    try:
        with open(path, 'w', encoding='utf-8', newline='\n') as fh:
            fh.write(content)
    except OSError as exc:
        print(f"\n❌ Compliance report not written to {path}: {exc}", file=sys.stderr)
        ctx.exit(1)
    print(f"\n🧭 Compliance report written: {path}")


@cli.command('audit')
@click.option('--profile', callback=nonempty_option, help='Configuration profile to use')
@click.option('--organization/--no-organization', default=False,
              help='Run across organization accounts (default: organization in kosty.yaml)')
@click.option('--regions', help='Comma-separated list of regions (e.g., us-east-1,eu-west-1)')
@click.option('--region', help='AWS region to scan (overrides regions in kosty.yaml)')
@click.option('--max-workers', type=MAX_WORKERS_RANGE, help='Maximum concurrent workers, 1-200')
@click.option('--output', default=None, type=click.Choice(list(ALL_FORMATS)),
              help='Output format (default: output in kosty.yaml, else console)')
@click.option('--save-to', callback=nonempty_save_to,
              help='Save output to S3 (s3://bucket/path) or local path (/path/to/file)')
@click.option('--allow-outside-cwd', is_flag=True, default=False,
              help='Permit --save-to local paths outside the current working directory')
@click.option('--cross-account-role', callback=nonempty_option, help='Role name for cross-account access')
@click.option('--org-admin-account-id', callback=account_id_option, help='Organization admin account ID')
@click.option('--profiles', is_flag=True, help='Run audit on all profiles from config file')
@click.option('--max-parallel-profiles', type=click.IntRange(1, 50), default=3, help='Max profiles to run in parallel (default: 3)')
@click.option('--max-accounts', type=click.IntRange(1, 50), default=None,
              help='Organization scans: accounts scanned at once (default: max_accounts in kosty.yaml, else min(max-workers, 4))')
@click.option('--verbose', is_flag=True, help='Show full finding details (ARN, risk, savings, check ID)')
@click.option('--debug', is_flag=True, help='Print check execution details, errors, and timing to stderr')
@click.option('--deep', is_flag=True,
              help='Also run deep-only checks and deep confirmations (SimulatePrincipalPolicy, CloudWatch Logs Insights)')
@click.option('--fail-on', 'fail_on', default=None,
              type=click.Choice(['critical', 'high', 'medium', 'low', 'info'], case_sensitive=False),
              help='Exit 6 when a finding at or above this severity is found (for CI gates). '
                   'Off by default: findings never change the exit code. Real errors (1/3/4/5) still win.')
@click.option('--baseline', 'baseline', default=None, callback=nonempty_option, type=click.Path(),
              help='Suppress findings already in this baseline file; only new findings are reported '
                   '(create it with --write-baseline). For CI: fail on what changed, not the backlog.')
@click.option('--write-baseline', 'write_baseline', default=None, callback=nonempty_option, type=click.Path(),
              help="Write this scan's findings to this file as a baseline, then exit normally. "
                   'Use the file later with --baseline. Cannot be combined with --baseline.')
@click.option('--framework', 'framework', default=None,
              type=click.Choice(['cis', 'fsbp'], case_sensitive=False),
              help='Print a compliance coverage summary for this framework after the scan: '
                   'cis (CIS AWS Foundations Benchmark v3.0.0) or fsbp (AWS Foundational Security '
                   'Best Practices). Findings already carry their control ids in the JSON report.')
@click.option('--compliance-report', 'compliance_report', default=None, callback=nonempty_option,
              type=click.Path(),
              help='Write a per-control compliance matrix (CIS and FSBP) to this HTML file after '
                   'the scan: each control is compliant, non-compliant or — for CIS, against the '
                   'full AWS Security Hub v3.0.0 crosswalk — not covered. Independent of --framework.')
@click.pass_context
def audit(ctx, profile, organization, region, regions, max_workers, output, save_to, allow_outside_cwd, cross_account_role, org_admin_account_id, profiles, max_parallel_profiles, max_accounts, verbose, debug, deep, fail_on, baseline, write_baseline, framework, compliance_report):
    """Run a full audit across all 37 services (cost + security)."""
    import sys
    from ..core.engine_scanner import EngineScanner
    from ..core.multi_profile_runner import MultiProfileRunner
    from ..core.exceptions import ConfigValidationError, ConfigNotFoundError

    ctx.ensure_object(dict)
    ctx.obj['verbose'] = verbose
    ctx.obj['debug'] = debug

    # Baseline / suppression file (lot 197): read suppresses known findings; write
    # snapshots the current ones. The two are mutually exclusive — reading and
    # overwriting in one run has no sensible meaning.
    if baseline and write_baseline:
        raise click.UsageError("--baseline and --write-baseline cannot be used together")
    baseline_set = frozenset()
    if baseline:
        from ..core.baseline import load_baseline, BaselineError
        try:
            baseline_set = load_baseline(baseline)
        except BaselineError as exc:
            raise click.BadParameter(str(exc), param_hint="'--baseline'")

    cli_args = {
        'organization': explicit_option(ctx, 'organization', organization),
        'region': region, 'regions': regions,
        'max_workers': max_workers, 'save_to': save_to, 'max_accounts': max_accounts,
        'cross_account_role': cross_account_role,
        'org_admin_account_id': org_admin_account_id,
    }

    if profiles:
        if profile or ctx.obj.get('profile_given'):
            # --profiles runs every profile: a --profile was silently ignored.
            raise click.UsageError("--profile cannot be used with --profiles (it runs every profile)")
        try:
            runner = MultiProfileRunner(config_file=ctx.obj.get('config_file'))
        except (ConfigValidationError, ConfigNotFoundError) as e:
            print_config_error(e)
            ctx.exit(1)
        # An invalid --region / --regions is an argument error (2), checked once
        # here: inside each profile it failed every profile (1), once per profile.
        given = {k: v for k, v in (('region', region), ('regions', regions)) if v is not None}
        group_regions = {k: v for k, v in group_args(ctx).items() if k in ('region', 'regions') and v is not None}
        if given or group_regions:
            settings_or_exit(ctx, runner.base_config, dict(cli_args, **given), group_args(ctx))
        # Same precedence as a single run: command, group, kosty.yaml, console.
        # --save-to on the command line alone writes JSON, as for `kosty audit`.
        output = implied_output(output or group_args(ctx).get('output')
                                or getattr(runner.base_config, 'file_config', {}).get('output'), save_to)
        if output not in ALL_FORMATS:
            print(f"\n❌ Configuration error: invalid output '{output}' ({', '.join(ALL_FORMATS)})",
                  file=sys.stderr)
            ctx.exit(1)
        verbose_notice(verbose, output)
        save_to_notice(save_to, output)
        cli_save_to = save_to
        save_to = save_to or group_args(ctx).get('save_to') or runner.base_config.get('save_to')
        output_dir = 'output'
        # The opt-out of kosty.yaml counts for the default ./output too, not only for a save_to.
        allow_outside_cwd = allow_outside_cwd or bool(runner.base_config.get('save_to_allow_outside'))
        # Only when a file is written: console output saves nothing.
        if save_to and writes_file(output):
            if (not save_to.endswith(('/', '\\'))
                    and os.path.splitext(save_to)[1].lower() in tuple(REPORT_FILE_EXTENSIONS.values())):
                message = "--profiles writes one report per profile: --save-to must be a directory"
                if cli_save_to:
                    raise click.BadParameter(message, param_hint="'--save-to'")
                print(f"\n❌ Configuration error: save_to: {message}", file=sys.stderr)
                ctx.exit(1)
            if save_to.startswith('s3://'):
                print("\n❌ --save-to s3:// is not supported with --profiles; use a local directory",
                      file=sys.stderr)
                ctx.exit(1)
            from ..core.storage import StorageManager
            if not run_async(StorageManager().validate_save_location(
                    save_to, allow_outside_cwd=allow_outside_cwd)):
                print("\n🛑 Save location validation failed. Aborting scan.", file=sys.stderr)
                ctx.exit(1)
            from ..core.storage import expand_home
            output_dir = expand_home(save_to)   # ~/reports, as single runs (lot 94)
        elif writes_file(output):
            # ./output (no save_to) is validated before the scan as a save_to is: confined
            # (`output -> ../elsewhere` was refused only after the whole scan), created if
            # absent and written to (a read-only current directory or ./output failed after
            # the whole scan; a link loop at its name raised a traceback on Python 3.10-3.12).
            from ..core.storage import StorageManager
            if not run_async(StorageManager().validate_save_location(
                    output_dir, allow_outside_cwd=allow_outside_cwd)):
                print("\n🛑 Save location validation failed. Aborting scan.", file=sys.stderr)
                ctx.exit(1)
        runner.run_parallel(dict(cli_args, debug=debug, deep=deep, baseline=baseline_set),
                            max_parallel=max_parallel_profiles, group_args=group_args(ctx))
        suppressed = sum(result.get('baseline_suppressed', 0) for result in runner.results.values())
        if baseline and suppressed:
            print(f"\n🔇 {suppressed} finding(s) suppressed by baseline ({baseline})")
        if write_baseline:
            _write_baseline_or_exit(ctx, [r.get('reporter') for r in runner.results.values()], write_baseline)
        if not prints_console(output) and any(round(result.get('total_savings') or 0, 2) > 0
                                               for result in runner.results.values()):
            # a "[profile] ✓ Completed: ... $X/month" line (stderr) showed a dollar
            # figure and no summary follows: its basis, once (stdout stays clean)
            from ..core.models import PRICING_BASIS_LINE
            print(PRICING_BASIS_LINE, file=sys.stderr)
        if prints_console(output):
            runner.print_summary()
            if verbose:
                for name, result in sorted(runner.results.items()):
                    print(f"\n### Profile {name}")
                    _print_verbose_findings(result['reporter'])
        _print_compliance_summary([r.get('reporter') for r in runner.results.values()],
                                  framework, verbose)
        if compliance_report:
            _write_compliance_report_or_exit(
                ctx, [r.get('reporter') for r in runner.results.values()], compliance_report)
        saved = True
        if writes_file(output):
            from ..core.exceptions import SaveLocationError
            try:
                runner.save_reports(output_format=output, output_dir=output_dir,
                                    allow_outside_cwd=allow_outside_cwd)
            except (OSError, SaveLocationError) as exc:
                # A general error (1), unless a profile's credentials (3),
                # permissions (4) or AWS availability (5) say more.
                from ..core.exceptions import ReportsNotSaved
                if isinstance(exc, ReportsNotSaved):
                    # the other files were written (listed above): each failure, by file
                    print(f"\n❌ Reports in {output_dir} not all saved:", file=sys.stderr)
                    for failure in exc.failures:
                        print(f"   • {failure}", file=sys.stderr)
                elif isinstance(exc, TimeoutError):
                    # A network share that stops answering ("operation timed out
                    # after 30s"), as a single run's "report not saved". The write
                    # abandoned may have left a report cut short or without its
                    # .sha256 (a hung open of the sidecar, a hung write / close).
                    print(f"\n❌ Report not saved to {output_dir}: {exc}; a report being written may be"
                          f" incomplete or lack its .sha256", file=sys.stderr)
                else:
                    print(f"\n❌ Could not write the reports to {output_dir}: {exc}", file=sys.stderr)
                saved = False
        # Check errors of every profile count (AccessDenied -> 4, ...); a
        # profile that failed outright is a general error (1).
        scan_errors = [err for result in runner.results.values() for err in result.get('errors', [])]
        # An aborted organization scan failed its profile; its cause still
        # decides the code (AccessDenied 4, throttling 5), as for `audit`.
        scan_errors += [str(err.get('error', '')) for err in runner.errors.values()
                        if str(err.get('error', '')).startswith('organization:')]
        refused = [err for result in runner.results.values() for err in result.get('loader_errors', [])]
        credentials_failed = any(err.get('credentials') for err in runner.errors.values())
        unavailable_failed = any(err.get('unavailable') for err in runner.errors.values())
        findings_exceed = _fail_on_exceeded(
            [result.get('reporter') for result in runner.results.values()], fail_on)
        exit_with_status(ctx, scan_errors, plugin_errors=list(runner.errors) + refused, saved=saved,
                         credentials_failed=credentials_failed, unavailable_failed=unavailable_failed,
                         findings_exceed=findings_exceed)
        return

    profile_name = profile or ctx.obj.get('profile') or 'default'
    config_manager = load_config_or_exit(ctx, profile_name)
    settings = settings_or_exit(ctx, config_manager, cli_args, group_args(ctx))
    # STS and the session use the first region actually scanned: an excluded
    # region (often an opt-in one not enabled) would fail before any scan.
    scanned = scanned_regions_or_exit(ctx, config_manager, settings['regions'])
    session_region = scanned[0]
    output = implied_output(output or group_args(ctx).get('output')
                            or getattr(config_manager, 'file_config', {}).get('output'), save_to)
    if output not in ALL_FORMATS:
        print(f"\n❌ Configuration error: invalid output '{output}' ({', '.join(ALL_FORMATS)})",
              file=sys.stderr)
        ctx.exit(1)
    verbose_notice(verbose, output)
    save_to_notice(save_to, output)
    # --save-to, else kosty.yaml's: a profile's save_to is validated here, where it is used
    # (S3://bkt/ was written to ./S3:/bkt/ and reported "saved"; save_to: ~ to the current directory)
    save_to = config_save_to_or_exit(ctx, config_manager, save_to)

    # The opt-out is enabled by either the CLI flag or the config key.
    if config_manager.get('save_to_allow_outside', False):
        allow_outside_cwd = True

    config_manager.scan_regions = scanned   # the proxies of every scanned region are checked (lot 188)
    session = session_or_exit(ctx, config_manager, region=session_region)

    if save_to and writes_file(output):
        from ..core.storage import StorageManager
        print(f"\n🔍 Validating save location: {save_to}")
        if not run_async(StorageManager(session=session).validate_save_location(
                save_to, allow_outside_cwd=allow_outside_cwd, output=output)):
            print("\n🛑 Save location validation failed. Aborting scan.", file=sys.stderr)
            ctx.exit(1)
        print("✅ Save location validated successfully")

    scanner = EngineScanner(
        settings['organization'],
        settings['regions'],
        settings['max_workers'],
        settings['cross_account_role'],
        settings['org_admin_account_id'],
        config_manager=config_manager,
        session=session,
        debug=debug,
        deep=deep,
        max_accounts=settings['max_accounts'],
        baseline=baseline_set,
    )
    reporter = run_async(scanner.run_comprehensive_scan())
    scan_errors = list(getattr(scanner, 'errors', None) or [])
    if any(str(e).startswith('organization:') for e in scan_errors):
        # The organization scan never started: no (empty) report, no "All
        # reports generated", only the error and its exit code.
        exit_with_status(ctx, scan_errors, plugin_errors=list(getattr(scanner, 'loader_errors', None) or []))
        return

    if baseline and scanner.baseline_suppressed:
        print(f"\n🔇 {scanner.baseline_suppressed} finding(s) suppressed by baseline ({baseline})")
    if write_baseline:
        _write_baseline_or_exit(ctx, [reporter], write_baseline)

    if prints_console(output):
        print("\n" + reporter.generate_summary_report())
        if verbose:
            _print_verbose_findings(reporter)
    _print_compliance_summary([reporter], framework, verbose)
    if compliance_report:
        _write_compliance_report_or_exit(ctx, [reporter], compliance_report)
    from .utils import _save_errors
    saved = True
    if output in ['json', 'all']:
        try:
            json_file = reporter.save_json_report(
                organization=settings['organization'],
                org_admin_account_id=settings['org_admin_account_id'],
                save_to=save_to,
                allow_outside_cwd=allow_outside_cwd,
                session=session,
            )
            print(f"\n📄 Detailed JSON report saved: {json_file}")
        except _save_errors() as e:
            print(not_saved_line('JSON', e), file=sys.stderr)
            saved = False
    if output in ['csv', 'all']:
        try:
            csv_file = reporter.save_csv_report(
                organization=settings['organization'],
                org_admin_account_id=settings['org_admin_account_id'],
                save_to=save_to,
                allow_outside_cwd=allow_outside_cwd,
                session=session,
            )
            print(f"📊 CSV report saved: {csv_file}")
        except _save_errors() as e:
            print(not_saved_line('CSV', e), file=sys.stderr)
            saved = False
    if output == 'junit':
        try:
            junit_file = reporter.save_junit_report(
                organization=settings['organization'],
                org_admin_account_id=settings['org_admin_account_id'],
                save_to=save_to,
                allow_outside_cwd=allow_outside_cwd,
                session=session,
            )
            print(f"\n🧪 JUnit report saved: {junit_file}")
        except _save_errors() as e:
            print(not_saved_line('JUnit', e), file=sys.stderr)
            saved = False
    if output == 'sarif':
        try:
            sarif_file = reporter.save_sarif_report(
                organization=settings['organization'],
                org_admin_account_id=settings['org_admin_account_id'],
                save_to=save_to,
                allow_outside_cwd=allow_outside_cwd,
                session=session,
            )
            print(f"\n🛡️  SARIF report saved: {sarif_file}")
        except _save_errors() as e:
            print(not_saved_line('SARIF', e), file=sys.stderr)
            saved = False
    if output == 'html':
        try:
            html_file = reporter.save_html_report(
                organization=settings['organization'],
                org_admin_account_id=settings['org_admin_account_id'],
                save_to=save_to,
                allow_outside_cwd=allow_outside_cwd,
                session=session,
            )
            print(f"\n📑 HTML report saved: {html_file}")
        except _save_errors() as e:
            print(not_saved_line('HTML', e), file=sys.stderr)
            saved = False
    if output == 'all':
        total = sum(sum(cmd['count'] for cmd in svc.values()) for acc in reporter.results.values() for svc in acc.values())
        if saved:
            print(f"\n🎉 All reports generated successfully!")
        print(f"📊 Total issues found: {total}")

    findings_exceed = _fail_on_exceeded([reporter], fail_on)
    exit_with_status(ctx, list(getattr(scanner, 'errors', None) or []),
                     plugin_errors=list(getattr(scanner, 'loader_errors', None) or []), saved=saved,
                     findings_exceed=findings_exceed)

@cli.command()
def version():
    """Show Kosty version."""
    click.echo(f"Kosty v{__version__}")


def _print_verbose_findings(reporter):
    """Print per-finding detail block after the summary (used with --verbose)."""
    from .utils import render_finding_lines
    print("\n" + "=" * 80)
    print("VERBOSE FINDINGS")
    print("=" * 80)
    for account_id, account_data in reporter.results.items():
        for service, service_data in account_data.items():
            for command_data in service_data.values():
                for item in command_data.get('items', []):
                    for line in render_finding_lines(item, service=service, verbose=True):
                        print(line)


cli.add_command(ec2)
cli.add_command(s3)
cli.add_command(rds)
cli.add_command(lambda_func)
cli.add_command(ebs)
cli.add_command(iam)
cli.add_command(eip)
cli.add_command(lb)
cli.add_command(nat)
cli.add_command(sg)
cli.add_command(cloudwatch)
cli.add_command(dynamodb)
cli.add_command(route53)
cli.add_command(apigateway)
cli.add_command(backup)
cli.add_command(snapshots)
cli.add_command(waf)
cli.add_command(public_exposure)
cli.add_command(cloudtrail)
cli.add_command(vpc)
cli.add_command(guardduty)
cli.add_command(awsconfig)
cli.add_command(secretsmanager)
cli.add_command(kms)
cli.add_command(acm)
cli.add_command(elasticache)
cli.add_command(sns)
cli.add_command(sqs)
cli.add_command(ecs)
cli.add_command(ssm)
cli.add_command(ai_audit)

if __name__ == '__main__':
    cli()


def main(prog_name: str = 'kosty', restore_signals: bool = False):
    """Console entry point (`kosty`, `python -m kosty`, Docker).

    After Ctrl-C, click prints "Aborted!" and exits 1; the interpreter then
    joined the scan's worker threads, still waiting on AWS calls (up to the
    read timeout × retries: minutes). They are abandoned instead: nothing is
    written after Ctrl-C.
    """
    import os
    import signal
    import threading
    import time
    from ..core import interrupts
    # Before click parses: the eager --help / --version options print before
    # the group callback runs (cp1252 stdout: UnicodeEncodeError on an emoji).
    _tolerate_narrow_encodings()
    interrupted = interrupts.reset()
    previous = {}
    for name in ('SIGINT', 'SIGTERM'):
        if hasattr(signal, name):
            try:
                previous[getattr(signal, name)] = signal.getsignal(getattr(signal, name))
            except (ValueError, OSError):
                pass

    first_at = []

    def on_sigint(signum, frame):
        interrupted.append(signum)
        now = time.monotonic()
        if not first_at:
            first_at.append(now)
        elif now - first_at[0] < 2:
            # a repeat while kosty is already stopping: recorded only (raised
            # inside the shutdown, a KeyboardInterrupt escaped main() and the
            # interpreter then joined the scan's threads); one more than 2 s
            # later raises again, in case the first was swallowed
            return
        if interrupts.cancel_running_loop():
            return   # the main thread's own asyncio loop: its tasks are cancelled
        signal.default_int_handler(signum, frame)   # KeyboardInterrupt, as before

    try:
        # Only over Python's own handler: an ignored SIGINT (a background job of
        # a script) stays ignored, as asyncio.Runner does.
        if signal.getsignal(signal.SIGINT) is signal.default_int_handler:
            signal.signal(signal.SIGINT, on_sigint)
        # SIGTERM (`docker stop`) stops the scan as Ctrl-C does: as PID 1 in a
        # container, Python ignored it and was killed after the grace period.
        if hasattr(signal, 'SIGTERM') and signal.getsignal(signal.SIGTERM) == signal.SIG_DFL:
            signal.signal(signal.SIGTERM, on_sigint)
    except (ValueError, OSError):   # not the main thread / no signals: keep the default
        pass
    try:
        try:
            cli.main(prog_name=prog_name)
        except KeyboardInterrupt:
            # a second Ctrl-C while the first one was handled: still exit 1, not
            # death by SIGINT (130)
            print("Aborted!", file=sys.stderr)
            raise SystemExit(1)
    except SystemExit as exc:
        try:
            # teardown (reports flushed, threads ending): a late Ctrl-C must not
            # turn the run's exit code into 130
            signal.signal(signal.SIGINT, signal.SIG_IGN)
            # a second SIGTERM (ours) during teardown: no KeyboardInterrupt traceback
            if hasattr(signal, 'SIGTERM') and signal.getsignal(signal.SIGTERM) is on_sigint:
                signal.signal(signal.SIGTERM, signal.SIG_IGN)
        except (ValueError, OSError):
            pass
        code = exc.code if isinstance(exc.code, int) else 1
        if interrupted and hasattr(signal, 'SIGTERM') and interrupted[-1] == signal.SIGTERM:
            code = 128 + signal.SIGTERM   # 143, as when the process was killed by it
        elif interrupted and code == 0:
            code = 1   # an interrupt that reached no code path still is not a success
        # any thread still running (daemon ones too: the per-service engine
        # thread's pool workers inherit daemon=True, and the interpreter still
        # joins concurrent.futures workers at exit, up to the AWS read timeout)
        # (not for an embedding program: its own threads are alive too, and
        # it gets SystemExit back to decide)
        # (always after an interrupt: under `python -m`, CPython re-raises a
        # KeyboardInterrupt it saw unhandled in code compiled from a string and
        # dies by SIGINT, 130, whatever code kosty chose)
        if interrupted and not restore_signals:
            for stream in (sys.stdout, sys.stderr):
                try:
                    stream.flush()
                except Exception:  # noqa: BLE001 - exiting anyway
                    pass
            os._exit(code)
        if code != exc.code:
            raise SystemExit(code) from exc
        raise
    finally:
        if restore_signals:
            interrupts.reset()   # the embedding program's next kosty calls start clean
            # a program embedding kosty gets its own handlers back (the console
            # entry point keeps SIGINT ignored for the interpreter's teardown)
            for signum, handler in previous.items():
                try:
                    signal.signal(signum, handler)
                except (ValueError, OSError, TypeError):
                    pass
