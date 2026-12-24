"""Shared utilities for all CLI service commands.

The key entry point here is execute_engine_command(), which every service
command calls. It handles config resolution, plugin loading, check selection,
execution, and output in one place so individual command files stay thin.
"""

from ..core.interrupts import run_async
import click
import json
import re
from datetime import datetime, timezone
from ..core.config import (AGE_DAYS_MAX, ConfigManager, DEFAULT_MAX_WORKERS, blank,
                           config_save_to_problem, save_to_problem,
                           resolve_run_settings)
from ..core.models import PRICING_BASIS, PRICING_BASIS_LINE
from ..core.output_formats import (
    ALL_FORMATS, findings_to_junit, findings_to_sarif, findings_to_html, writes_file, prints_console,
)

# Bounds shared by every --max-workers option (kosty.yaml enforces the same).
MAX_WORKERS_RANGE = click.IntRange(1, 200)
# --days (exit 2 out of range): 1 to 100 years (config.AGE_DAYS_MAX, kosty.yaml thresholds the same);
# a window read from CloudWatch metrics is clamped to their 455-day retention by the checks
# (cloudwatch_utils.metric_window_days), as `ec2 audit --days` also sets the stopped-instance age.
AGE_DAYS = click.IntRange(1, AGE_DAYS_MAX)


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
    f = click.option('--profile', callback=nonempty_option, help='Configuration profile to use')(f)
    f = click.option('--output', default=None, type=click.Choice(list(ALL_FORMATS)),
                     help='Output format (default: output in kosty.yaml, else console)')(f)
    f = click.option('--save-to', callback=nonempty_save_to,
                     help='Save output to S3 (s3://bucket/path) or local path (/path/to/file)')(f)
    f = click.option('--allow-outside-cwd', is_flag=True, expose_value=False,
                     callback=_allow_outside_cwd_callback, is_eager=False,
                     help='Permit --save-to local paths outside the current working directory')(f)
    f = click.option('--regions', help='Comma-separated list of regions (e.g., us-east-1,eu-west-1)')(f)
    f = click.option('--max-workers', type=MAX_WORKERS_RANGE, default=None,
                     help=f'Maximum number of worker threads, 1-200 (default: max_workers in kosty.yaml, else {DEFAULT_MAX_WORKERS})')(f)
    f = click.option('--region', help='AWS region to scan (overrides regions in kosty.yaml)')(f)
    f = click.option('--organization/--no-organization', default=False,
                     help='Scan the entire AWS organization (default: organization in kosty.yaml)')(f)
    f = click.option('--cross-account-role', default=None, callback=nonempty_option,
                     help='Role name for cross-account access (default: cross_account_role in kosty.yaml, else OrganizationAccountAccessRole)')(f)
    f = click.option('--org-admin-account-id', callback=account_id_option,
                     help='Organization admin account ID (if different from current account)')(f)
    f = click.option('--verbose', is_flag=True, expose_value=False, callback=_verbose_callback, is_eager=False,
                     help='Show full finding details (ARN, risk, savings, check ID)')(f)
    f = click.option('--debug', is_flag=True, expose_value=False, callback=_debug_callback, is_eager=False,
                     help='Print check execution details, errors, and timing to stderr')(f)
    return f

def explicit_option(ctx, name, value):
    """Return *value* only when the user actually passed option *name*.

    Flags such as --organization always have a value (False when absent), so
    "not given" must be read from click's parameter source. A default value is
    reported as None so it never overrides kosty.yaml.
    """
    from click.core import ParameterSource
    try:
        source = ctx.get_parameter_source(name)
    except Exception:
        return value
    if source is None or source in (ParameterSource.DEFAULT, ParameterSource.DEFAULT_MAP):
        return None
    return value


def load_config_or_exit(ctx, profile_name, config_file=None):
    """Build the ConfigManager, or print the problem and exit with code 1.

    There is deliberately no fallback to a bare boto3.Session(): scanning the
    caller's default account after a config error (and printing "No issues
    found") hides the error and audits the wrong account.
    """
    from ..core.exceptions import ConfigValidationError, ConfigNotFoundError
    if config_file is None and ctx.obj:
        config_file = ctx.obj.get('config_file')
    try:
        return ConfigManager(config_file=config_file, profile=profile_name)
    except (ConfigValidationError, ConfigNotFoundError) as e:
        print_config_error(e)
        ctx.exit(1)


def print_config_error(error):
    """Print a configuration error once, one bullet per problem."""
    import sys
    from ..core.exceptions import ConfigValidationError
    problems = [line for line in str(error).splitlines() if line.strip()]
    if isinstance(error, ConfigValidationError):
        print("\n❌ Configuration validation failed:\n", file=sys.stderr)
        for problem in problems:
            print(f"  • {problem}", file=sys.stderr)
        print("\n🛑 Fix errors before running Kosty.\n", file=sys.stderr)
    else:
        print(f"\n❌ Configuration error: {error}", file=sys.stderr)


def settings_or_exit(ctx, config_manager, cli_args, group):
    """resolve_run_settings, turning an invalid --region / --regions into exit 2."""
    from ..core.exceptions import ConfigValidationError, EmptyRegionsError
    try:
        return resolve_run_settings(config_manager, cli_args, group)
    except EmptyRegionsError as e:
        print_config_error(e)   # kosty.yaml, not an option: exit 1
        ctx.exit(1)
    except ConfigValidationError as e:
        raise click.BadParameter(str(e), param_hint="'--region' / '--regions'")


def account_id_option(ctx, param, value):
    """--org-admin-account-id: a 12-digit AWS account id (as kosty.yaml requires)."""
    if value is None:
        return value
    value = str(value).strip()
    if not (len(value) == 12 and value.isdigit()):
        raise click.BadParameter(f"'{value}' is not a 12-digit AWS account id")
    return value


def scanned_regions_or_exit(ctx, config_manager, regions):
    """Regions left after kosty.yaml exclusions; exit 1 when none is left."""
    import sys
    if config_manager:
        regions = [r for r in regions if not config_manager.should_exclude_region(r)]
    if not regions:
        print("\n❌ Every requested region is excluded by kosty.yaml (exclude.regions): nothing to scan.",
              file=sys.stderr)
        ctx.exit(1)
    return regions


def session_or_exit(ctx, config_manager, region=None):
    """Return the configured AWS session, or exit with code 3 (credentials error), 1 for
    retry settings botocore refuses (a configuration error).

    *region* is the scan's first region: STS and the session use it (the callers set
    config_manager.scan_regions, every scanned region, for the proxy check).
    """
    import sys
    from ..core.exceptions import AuthenticationError, AWSUnavailableError, ConfigValidationError
    try:
        session = config_manager.get_aws_session(region=region)
    except ConfigValidationError as exc:
        # retry settings botocore refuses (AWS_RETRY_MODE, ...): before the scan, exit 1
        print_config_error(exc)
        ctx.exit(1)
    except AWSUnavailableError as exc:
        if not getattr(exc, 'printed', False):
            print(f"\n❌ {exc}", file=sys.stderr)
        ctx.exit(5)
    except AuthenticationError as exc:
        # Some failures (MFA without a terminal, a missing AWS_PROFILE) were not
        # printed before exiting 3; the role / profile ones already are.
        if not getattr(exc, 'printed', False):
            print(f"\n❌ {exc}", file=sys.stderr)
        ctx.exit(3)
    try:
        credentials = session.get_credentials()
        if hasattr(credentials, 'get_frozen_credentials'):
            # Resolved now: a ~/.aws/config role with MFA asks its code here, and
            # a wrong / empty code or STS down is reported before the scan.
            credentials.get_frozen_credentials()
    except Exception as exc:
        # e.g. a failing credential_process ("vault: token expired"), an expired
        # SSO login, a refused role or MFA code: the reason and the usual hint.
        from kosty.providers.aws.session_utils import describe_credentials_error
        try:
            kind, message = describe_credentials_error(exc)
        except ConfigValidationError as config_error:   # a user agent http.client refused (lot 188)
            print_config_error(config_error)
            ctx.exit(1)
        print(f"\n❌ {message}", file=sys.stderr)
        ctx.exit(5 if kind == 'unavailable' else 3)
    if credentials is None:
        # Checked once here (the result above: a second lookup probed the
        # instance metadata again): otherwise every check probes the credential chain
        # (instance metadata, ~6 s) on its own before failing.
        print("\n❌ No AWS credentials found (environment, ~/.aws, SSO or instance role)."
              " Configure credentials or set aws_profile / role_arn in kosty.yaml.", file=sys.stderr)
        ctx.exit(3)
    from kosty.providers.aws import session_utils
    try:
        problem = session_utils.rejected_credentials(session)
    except ConfigValidationError as exc:   # a user agent http.client refused (lot 188)
        print_config_error(exc)
        ctx.exit(1)
    except AWSUnavailableError as exc:
        # STS throttled / unreachable after its retries: retry later (5), at once
        print(f"\n❌ {exc}", file=sys.stderr)
        ctx.exit(5)
    if problem:
        # Wrong keys used to surface per check as "permission denied" (exit 4),
        # an expired SSO login as 148 failed checks (exit 1), with a "0 issues" report.
        print(f"\n❌ {session_utils.credentials_problem_message(problem)}", file=sys.stderr)
        ctx.exit(3)
    return session


def has_credentials(session):
    """True when the session resolves credentials (test doubles count as having them)."""
    try:
        return session.get_credentials() is not None
    except Exception:
        return False


def group_args(ctx):
    """Options given on the `kosty` group itself (None = not given)."""
    root = ctx.find_root()
    obj = root.obj or {}
    return obj.get('group_args', {})


def _resolve_scan_params(ctx, profile, organization, region, max_workers, regions, cross_account_role, org_admin_account_id,
                         output=None, save_to=None):
    """Resolve session, region list, worker count, org settings and the report output.

    Precedence is defined once, in config.resolve_run_settings: command option >
    `kosty` group option > profile block > default block > built-in default.
    A config or credentials problem stops the command (exit 1 / 3).

    Returns:
        (session, regions, max_workers, config_manager, org, output, save_to) where org
        is a dict with organization, cross_account_role and org_admin_account_id, and
        output / save_to are resolve_output's (option, else kosty.yaml).
    """
    obj = ctx.find_root().obj or {}
    profile_name = profile or obj.get('profile') or 'default'
    config_manager = load_config_or_exit(ctx, profile_name, obj.get('config_file'))
    settings = settings_or_exit(ctx, config_manager, {
        'organization': explicit_option(ctx, 'organization', organization),
        'region': region, 'regions': regions,
        'max_workers': max_workers, 'cross_account_role': cross_account_role,
        'org_admin_account_id': org_admin_account_id,
    }, group_args(ctx))
    # First region actually scanned (exclude.regions applied), like `kosty audit`.
    # Every region excluded is a config error (exit 1): said before any
    # credentials lookup (an MFA prompt, STS), as `kosty audit` does.
    scanned = scanned_regions_or_exit(ctx, config_manager, settings['regions'])
    # The output / save_to config errors (a profile's save_to: " s3://bkt/", an invalid
    # output) exit 1 before the credentials too, as in `kosty audit`: they exited 3 (or
    # asked an MFA code first) in per-service and `kosty ai` commands.
    output, save_to = resolve_output(ctx, config_manager, output, save_to)
    config_manager.scan_regions = scanned   # the proxies of every scanned region are checked (lot 188)
    session = session_or_exit(ctx, config_manager, region=scanned[0])
    org = {
        'organization': settings['organization'],
        'cross_account_role': settings['cross_account_role'],
        'org_admin_account_id': settings['org_admin_account_id'],
    }
    return session, settings['regions'], settings['max_workers'], config_manager, org, output, save_to


def nonempty_save_to(ctx, param, value):
    """--save-to "" (an unset shell variable): a usage error, as --regions "".
    So is a value of invisible characters only (a zero-width space): it was a directory."""
    if value is not None and blank(str(value)):
        raise click.BadParameter("is empty", param_hint="'--save-to'")
    if save_to_problem(value):
        # S3://bkt/ or s3:/bkt/ was written to ./S3:/bkt/ and reported "saved"
        raise click.BadParameter(save_to_problem(value), param_hint="'--save-to'")
    return value


def nonempty_option(ctx, param, value):
    """--profile "" / --config-file "" / --cross-account-role "" (an unset
    shell variable): a usage error, as --save-to "".

    Taken as "not given", they audited the default profile, read ./kosty.yaml
    instead of the intended file, or used the default role, without a word.
    """
    if value is not None and not str(value).strip():
        raise click.BadParameter("is empty", param_hint=f"'{param.opts[0]}'")
    return value


def resolve_output(ctx, config_manager, output, save_to):
    """--output / --save-to, falling back to `output:` / `save_to:` in kosty.yaml.

    --save-to on the command line with no output format anywhere implies
    JSON: it used to write nothing at all, silently (the default output is the
    console).
    """
    import sys
    # file_config: only an `output:` actually written in kosty.yaml (not the built-in default)
    chosen = (output or group_args(ctx).get('output')
              or (getattr(config_manager, 'file_config', {}).get('output') if config_manager else None))
    output = implied_output(chosen, save_to)
    if output not in ALL_FORMATS:
        print(f"\n❌ Configuration error: invalid output '{output}' ({', '.join(ALL_FORMATS)})",
              file=sys.stderr)
        ctx.exit(1)
    return output, config_save_to_or_exit(ctx, config_manager, save_to)


def config_save_to_or_exit(ctx, config_manager, save_to):
    """--save-to, else kosty.yaml's save_to, validated where it is used: a config error
    (exit 1, before the credentials) when that one cannot be a report location.

    The config loader validates the default block's save_to; a profile's (`save_to: ~`,
    `123`, `""`, invisible characters, `S3://bkt/`) is validated here, only when no
    --save-to replaces it (`save_to: 123` was refused with `--save-to ok/` while `""` was not).
    """
    if save_to or config_manager is None:
        return save_to
    value = config_manager.get('save_to')
    block = getattr(config_manager, 'profile_block', None)
    if isinstance(block, dict) and 'save_to' in block:
        problem = config_save_to_problem(block['save_to'])   # any type, null too
    else:
        problem = config_save_to_problem(value) if isinstance(value, str) else ''
    if problem:
        from ..core.exceptions import ConfigValidationError
        print_config_error(ConfigValidationError(problem))
        ctx.exit(1)
    return value


def implied_output(chosen, cli_save_to):
    """The output format: *chosen*, else JSON when --save-to was given, else console."""
    if chosen:
        return chosen
    if cli_save_to:
        print("ℹ️  --save-to given without --output: writing a JSON report (use --output csv or all to change).")
        return 'json'
    return 'console'


def check_overrides(mapping):
    """Build the engine's per-check kwargs, dropping options the user did not set.

    ``{'aws-ec2-001': {'days': None}, 'aws-ec2-003': {'cpu_threshold': 30}}``
    becomes ``{'aws-ec2-003': {'cpu_threshold': 30}}``.
    """
    result = {}
    for check_id, params in mapping.items():
        given = {k: v for k, v in params.items() if v is not None}
        if given:
            result[check_id] = given
    return result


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
            load_plugins=False,   # the command loaded them (_ensure_plugins_loaded)
        )
        return run_async(scanner.run_service_across_organization(**run_kwargs))

    from ..core.engine import ScanEngine
    engine = ScanEngine(max_workers=workers)
    return _off_main_thread(engine, lambda: engine.run_service(session, reg_list, config_manager=config_manager,
                                                               debug=debug, **run_kwargs))


def _off_main_thread(engine, run):
    """Run *run* in a worker thread; the main thread only sleeps until it ends.

    A Ctrl-C (KeyboardInterrupt) lands on the main thread: inside the engine it
    could interrupt a lock acquire (a future's, the completion queue's) and
    leave the lock held: the process then hung at shutdown. Here it lands in
    time.sleep, which holds no lock, and cancels the engine instead.
    """
    import threading
    import time
    box = {}

    def work():
        try:
            box['result'] = run()
        except BaseException as exc:   # noqa: BLE001 - re-raised on the main thread
            box['error'] = exc
    worker = threading.Thread(target=work, name='kosty-engine', daemon=True)
    try:
        worker.start()   # inside the try: a Ctrl-C during the start cancels too
        from ..core.interrupts import stop_if_interrupted
        while worker.is_alive():
            stop_if_interrupted()   # an interrupt swallowed elsewhere (a finalizer) still stops
            time.sleep(0.1)
    except KeyboardInterrupt:
        engine.cancel()
        raise
    if 'error' in box:
        raise box['error']
    return box['result']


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

    cli_save_to = save_to
    session, reg_list, workers, config_manager, org, output, save_to = _resolve_scan_params(
        ctx, profile, organization, region, max_workers, regions,
        cross_account_role, org_admin_account_id, output=output, save_to=save_to
    )
    # Unset threshold flags arrive as None: drop them so each check falls back
    # to kosty.yaml `thresholds:` and then to its own default.
    kwargs = {k: v for k, v in kwargs.items() if v is not None and v != {}}
    verbose_notice(verbose, output)
    save_to_notice(cli_save_to, output)

    # The opt-out is enabled by either the CLI flag or the config key.
    if config_manager and config_manager.get('save_to_allow_outside', False):
        allow_outside_cwd = True

    reg_list = scanned_regions_or_exit(ctx, config_manager, reg_list)

    if config_manager and service_name and config_manager.should_exclude_service(service_name):
        # Documented as "completely skipped": per-service commands too.
        print(f"\n⏭️  {service_name} is excluded by kosty.yaml (exclude.services): nothing to scan.")
        return

    validate_save_or_exit(ctx, save_to, output, allow_outside_cwd, session=session)

    strict_plugins = bool(config_manager.get('strict_plugins', False)) if config_manager else False
    plugin_errors = _ensure_plugins_loaded(strict=strict_plugins, debug=debug)

    if not check_id:
        service_checks_or_exit(ctx, [service_name])
    if check_id:
        from ..core.registry import registry
        entry = registry.get_check(check_id)
        if entry is None:
            # its plugin is missing or was refused: not a clean "No issues found"
            print(f"❌ {check_id} is not available (its plugin is missing or was refused; see the messages above)",
                  file=sys.stderr)
            ctx.exit(1)
        if entry and entry['metadata'].requires_deep and not kwargs.get('deep'):
            # Otherwise the engine filters the only check out and prints a
            # clean "No issues found".
            raise click.UsageError(f"{check_id} only runs with --deep (it queries CloudWatch Logs Insights)")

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
    # Plugins refused by the loader (strict mode, integrity failure) are
    # errors of this run too; they used to be dropped silently.
    for err in plugin_errors:
        if err not in result.errors and f"plugin loader: {err}" not in result.errors:
            result.errors.insert(0, f"plugin loader: {err}")

    org_abort = report_scan_errors(result.errors, debug)
    if org_abort:
        # The organization scan never started: no (empty) report, as for `kosty audit`.
        exit_with_status(ctx, result.errors, plugin_errors=plugin_errors)
        return

    findings = result.findings
    if config_manager:
        findings = [
            f for f in findings
            if not (f.arn and config_manager.should_exclude_arn(f.arn))
        ]

    saved = _output_findings(findings, service_name, output, save_to, verbose=verbose,
                             organization=bool(org.get('organization')),
                             allow_outside_cwd=allow_outside_cwd, errors=result.errors,
                             session=session, accounts=getattr(result, 'accounts_scanned', None),
                             regions=reg_list)
    exit_with_status(ctx, result.errors, plugin_errors=plugin_errors, saved=saved)


def report_scan_errors(errors, debug=False) -> list:
    """Print a scan's errors the same way for every command; return the
    organization-abort errors (the scan never started).

    Failed checks are counted; accounts not scanned are named (as `kosty audit
    --organization`); an organization abort is not a failed check, and its
    cause was already printed by the scanner (validation, account listing).
    """
    import sys
    from ..core.exit_codes import NOT_SCANNED_MARKER
    org_abort = [e for e in errors if str(e).startswith('organization:')]
    not_scanned = [e for e in errors if NOT_SCANNED_MARKER in str(e)]
    from ..core.exit_codes import errors_hint, failed_check_count
    checks = failed_check_count(errors)
    if checks:
        print(
            f"\n⚠️  {checks} check(s) could not complete or returned partial"
            f" results{errors_hint(errors)}; re-run with --debug for per-check details.",
            file=sys.stderr,
        )
    for err in not_scanned:
        print(f"✗ {err}", file=sys.stderr)
    for err in org_abort:
        if str(err).strip() == 'organization: no account to scan':
            # nothing failed (the scanner printed nothing): every account is
            # excluded by kosty.yaml or none is active
            print("❌ organization: no account to scan (every account excluded or none active)",
                  file=sys.stderr)
    if debug:
        for err in errors:
            print(f"[DEBUG]   ✗ {err}", file=sys.stderr)
    return org_abort


def save_to_notice(save_to, output) -> None:
    """--save-to with console output writes nothing: say so instead of doing nothing."""
    import sys
    if save_to and not writes_file(output):
        print(f"ℹ️  --save-to {save_to} is ignored: the output is console (no report is written); "
              f"use --output json, csv or all.", file=sys.stderr)


def verbose_notice(verbose, output) -> None:
    """--verbose only changes the console output: say so instead of doing nothing."""
    if verbose and not prints_console(output):
        print(f"ℹ️  --verbose only changes the console output (--output console or all); "
              f"the {output} report always holds every field.")


def exit_with_status(ctx, errors, plugin_errors=(), saved=True, credentials_failed=False,
                     unavailable_failed=False, findings_exceed=False):
    """Exit with the documented code (docs/CLI_REFERENCE.md, "Exit Codes").

    Credentials (3) > permission denied (4) > service unavailable (5) >
    general error (1: refused plugins, report not saved). Findings alone
    never change the exit code. *credentials_failed*: a profile of
    `audit --profiles` stopped on its credentials (3); *unavailable_failed*: one
    could not reach AWS STS (5, unless a stronger code applies).

    *findings_exceed* is the opt-in `--fail-on` policy: when the scan otherwise
    succeeded (code 0), findings at or above the chosen severity exit 6. A real
    error (1/3/4/5) always wins — the scan was incomplete, which matters more
    than a threshold — so 6 never masks it.
    """
    from ..core.exit_codes import (
        CREDENTIALS_ERROR, FINDINGS_THRESHOLD, GENERAL_ERROR, SERVICE_UNAVAILABLE, exit_code_for_errors,
    )
    code = CREDENTIALS_ERROR if credentials_failed else exit_code_for_errors(errors)
    if unavailable_failed and code in (0, GENERAL_ERROR):
        code = SERVICE_UNAVAILABLE   # 5 over 1
    if not code and (plugin_errors or saved is False):
        code = GENERAL_ERROR
    if not code and findings_exceed:
        code = FINDINGS_THRESHOLD   # only an otherwise-clean scan: 1/3/4/5 win
    if code:
        ctx.exit(code)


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
    global _PLUGIN_LOAD_ERRORS
    if registry.count > 0 and _PLUGIN_LOAD_ERRORS is not None and not strict:
        return list(_PLUGIN_LOAD_ERRORS)
    from ..core import loader as loader_module
    loader = loader_module.PluginLoader()
    plugins_dir = loader_module.native_plugins_dir()
    # Not skipped when it is no directory (kosty run from a zip): the loader
    # says so, exit 1, instead of "No issues found" from 0 checks.
    loader.load_directory(plugins_dir, strict=strict, debug=debug)
    loader.require_checks(plugins_dir)
    for warning in loader.warnings:
        print(f"⚠️  plugin loader: {warning}", file=sys.stderr)
    for error in loader.errors:
        print(f"❌ plugin loader: {error}", file=sys.stderr)
    for warning in registry.warnings:
        print(f"⚠️  registry: {warning}", file=sys.stderr)
    _PLUGIN_LOAD_ERRORS = list(loader.errors)
    return list(_PLUGIN_LOAD_ERRORS)


def service_checks_or_exit(ctx, services) -> None:
    """Exit 1 when a service to scan has no check loaded (its plugins missing or refused).

    Its scan would run nothing and say "No issues found", exit 0. A cost / security
    filter that leaves no check of a loaded service is not this case.
    """
    import sys
    from ..core.registry import registry
    missing = [service for service in services if service and not registry.get_checks_by_service(service)]
    if missing:
        print(f"❌ No {', '.join(missing)} check is available (its plugins are missing or were refused; see the"
              f" messages above): nothing would be scanned", file=sys.stderr)
        ctx.exit(1)


# Errors of the first plugin load in this process (None = not loaded yet).
_PLUGIN_LOAD_ERRORS = None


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


# A dollar amount in a console line: "Savings: $83.95/mo", a risk text's "$16.43/mo per ALB".
_DOLLAR_FIGURE = re.compile(r'\$\d')


def shows_an_estimate(item, lines) -> bool:
    """True when *lines* (the console lines of finding *item*) show one of its dollar estimates:
    the finding has savings and a line carries a dollar figure (the "Savings:" line, printed
    with --verbose only, or a risk / issue text naming the amount). The 'Pricing basis' line
    goes with those only: under savings that are not shown it named the basis of nothing. A
    check's dollar figure without savings names its basis itself (lot 157)."""
    return (item.get('monthly_savings') or 0) > 0 and any(_DOLLAR_FIGURE.search(line) for line in lines)


def _serialize_findings_json(items, service_name, total, errors=None, accounts=None, regions=None):
    """Return the service-shaped JSON report as a string.

    Shape is preserved from earlier releases
    ({scan_timestamp, service, total_issues, results}) so existing consumers
    and dashboards keep working; only the write mechanism moved to
    StorageManager.
    """
    report = {
        'scan_timestamp': datetime.now(timezone.utc).isoformat(),
        'service': service_name,
        'total_issues': total,
        'results': items,
        'summary': dict({'total_issues': total,
                         'accounts_with_findings': len({i.get('AccountId') for i in items if i.get('AccountId')})},
                        # accounts scanned, when known (one for a single-account scan)
                        **({'total_accounts': accounts} if accounts is not None else {})),
        # checks / accounts that could not complete (dashboard banner): an
        # account that was not scanned has no findings but is not clean
        'errors': [str(e) for e in errors or []],
        # what the monthly_savings figures are (models.PRICING_BASIS)
        'pricing_basis': PRICING_BASIS,
    }
    if regions is not None:
        # the regions scanned (kosty.yaml exclusions applied): two reports of one account
        # and service could not be told apart (audit 50)
        report['regions'] = list(regions)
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


def _persist_report(content, filename, save_to, file_format, allow_outside_cwd, session=None, first=1):
    """Write a serialized report through StorageManager and return the path/URL.

    StorageManager handles s3:// uploads, network-share timeouts, and local-cwd
    confinement (unless allow_outside_cwd is set). When save_to is empty the
    report is written to filename in the current directory, matching the prior
    per-service behavior. A default name taken by another run's report gets a suffix
    (name_2 ...), *first* tried first: the JSON's, for the CSV of the same run.
    """
    import asyncio
    from ..core.storage import StorageManager
    return run_async(
        StorageManager(session=session).save_file(
            content, filename, save_to or '', file_format,
            allow_outside_cwd=allow_outside_cwd, first=first,
        )
    )


# Everything a report write can raise once the scan is done: a refused path,
# an S3 error, a read-only or unreachable directory, a share timeout, and a
# proxy's HTML page answering the upload (ResponseParserError, raised by
# refuse_html_page: not a BotoCoreError, it crashed the run with a traceback).
def _save_errors():
    from botocore.exceptions import BotoCoreError, ClientError
    from botocore.parsers import ResponseParserError
    from ..core.exceptions import SaveLocationError
    return (SaveLocationError, ClientError, BotoCoreError, ResponseParserError, OSError)


def not_saved_line(kind, error) -> str:
    """The "❌ <kind> report not saved: <error>" line of a single run. On a network share that
    stopped answering (TimeoutError: "operation timed out after 30s"), the write abandoned may
    have left the report cut short or without its .sha256, as `audit --profiles` says."""
    hint = "; a report being written may be incomplete or lack its .sha256" if isinstance(error, TimeoutError) else ""
    from ..core.exceptions import SidecarNotSaved
    if isinstance(error, SidecarNotSaved):
        return f"\n❌ {kind} report {error}"   # written, its .sha256 refused
    return f"\n❌ {kind} report not saved: {error}{hint}"


def validate_save_or_exit(ctx, save_to, output, allow_outside_cwd, session=None):
    """Probe --save-to before scanning (exit 1 when unusable), as `kosty audit` does."""
    import asyncio
    import sys
    if not save_to or not writes_file(output):
        return
    from ..core.storage import StorageManager
    try:
        ok = run_async(StorageManager(session=session).validate_save_location(
            save_to, allow_outside_cwd=allow_outside_cwd, output=output))
    except _save_errors() as e:
        print(f"\n❌ Save location unusable: {e}", file=sys.stderr)
        ok = False
    if not ok:
        print("\n🛑 Save location validation failed. Aborting before the scan.", file=sys.stderr)
        ctx.exit(1)


def _report_account(items, organization=False, session=None) -> str:
    """Account in a report name (per-service and `kosty ai`).

    'org' for an organization scan or findings of several accounts; the one
    account otherwise, the scanned one when there is no finding (its id is
    cached by the startup STS check); 'unknown' only when it cannot be known.
    """
    accounts = {item.get('AccountId') for item in items if item.get('AccountId')}
    if organization or len(accounts) > 1:
        return 'org'
    if accounts:
        return next(iter(accounts))
    if session is not None:
        try:
            from kosty.providers.aws.session_utils import get_account_id
            return get_account_id(session)
        except Exception:
            pass
    return 'unknown'


def report_suffix(filename, dest):
    """The suffix a default report name got (storage.report_suffix); 1 for anything else."""
    from ..core.storage import report_suffix as suffix
    return suffix(filename, dest) if isinstance(dest, str) else 1


def _output_findings(findings, service_name, output, save_to=None, verbose=False,
                     allow_outside_cwd=False, errors=None, session=None, organization=False, accounts=None,
                     regions=None):
    """Display findings in the requested format.

    File writes go through StorageManager so --save-to accepts both s3://
    URLs and local paths; local paths are confined to the current working
    directory unless allow_outside_cwd is set (CLI --allow-outside-cwd or the
    save_to_allow_outside config key).
    """
    import sys
    items = [f.to_dict() for f in findings]
    total = len(items)
    saved = True

    if prints_console(output):
        if total == 0 and errors:
            # Not a clean bill of health: some checks or accounts could not run.
            from ..core.exit_codes import NOT_SCANNED_MARKER, failed_check_count
            not_scanned = sum(NOT_SCANNED_MARKER in str(e) for e in errors)   # (`accounts` is the scanned count)
            checks = failed_check_count(errors)
            loader = [str(e) for e in errors if str(e).startswith('plugin loader:')]
            parts = ([f"{checks} check(s)"] if checks else []) + ([f"{not_scanned} account(s)"] if not_scanned else [])
            if any('Refused all plugins' in e for e in loader):
                parts.append("every plugin (refused by the plugin loader)")
                loader = []
            notes = ([f"{', '.join(parts)} could not run"] if parts else []) \
                + ([f"{len(loader)} plugin loader error(s)"] if loader else [])
            print(f"\n⚠️  {service_name.upper()}: no issues found by the checks that completed;"
                  f" {'; '.join(notes)} (see the messages above)")
        elif total == 0:
            print(f"\n✅ {service_name.upper()}: No issues found")
        else:
            loader = sum(str(e).startswith('plugin loader:') for e in errors or [])
            print(f"\n🔍 {service_name.upper()}: {total} issues found"
                  + (f" ({loader} plugin loader error(s): see ❌ above)" if loader else ""))
            print("─" * 50)
            priced = False
            for item in items:
                lines = render_finding_lines(item, verbose=verbose)
                for line in lines:
                    print(line)
                priced = priced or shows_an_estimate(item, lines)
            if priced:
                print(PRICING_BASIS_LINE)   # us-east-1 prices, whatever the region

    # One name (timestamp, account) for the JSON and the CSV of one run.
    timestamp = datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')
    account_id = _report_account(items, organization, session) if writes_file(output) else None
    first = 1   # the suffix the JSON got (another run's report at its name): the CSV tries it first
    if output in ['json', 'all']:
        filename = f"kosty_{service_name}_{account_id}_{timestamp}.json"
        content = _serialize_findings_json(items, service_name, total, errors=errors,
                                           accounts=accounts if organization
                                           else (0 if account_id in (None, 'unknown') else 1),   # always present, as in ai
                                           regions=regions)
        try:
            dest = _persist_report(content, filename, save_to, 'json', allow_outside_cwd, session=session)
            first = report_suffix(filename, dest)
            print(f"\n📄 JSON report saved: {dest}")
        except _save_errors() as e:
            # Keep going: the CSV may still be wanted, and the exit code says it failed.
            print(not_saved_line('JSON', e), file=sys.stderr)
            saved = False

    if output in ['csv', 'all']:
        filename = f"kosty_{service_name}_{account_id}_{timestamp}.csv"
        # Zero findings still produce a (header-only) file so scripts that
        # expect one do not break.
        content = _serialize_findings_csv(items) if items else _empty_findings_csv()
        try:
            dest = _persist_report(content, filename, save_to, 'csv', allow_outside_cwd, session=session,
                                   **({'first': first} if first != 1 else {}))
            print(f"📊 CSV report saved: {dest}" + ("" if items else " (0 findings)"))
        except _save_errors() as e:
            print(not_saved_line('CSV', e), file=sys.stderr)
            saved = False

    if output == 'junit':   # additive, explicit — never implied by 'all'
        filename = f"kosty_{service_name}_{account_id}_{timestamp}.xml"
        content = findings_to_junit(items, datetime.now(timezone.utc))
        try:
            dest = _persist_report(content, filename, save_to, 'junit', allow_outside_cwd, session=session)
            print(f"🧪 JUnit report saved: {dest}")
        except _save_errors() as e:
            print(not_saved_line('JUnit', e), file=sys.stderr)
            saved = False

    if output == 'sarif':   # additive, explicit — never implied by 'all'
        filename = f"kosty_{service_name}_{account_id}_{timestamp}.sarif"
        content = findings_to_sarif(items, datetime.now(timezone.utc))
        try:
            dest = _persist_report(content, filename, save_to, 'sarif', allow_outside_cwd, session=session)
            print(f"🛡️  SARIF report saved: {dest}")
        except _save_errors() as e:
            print(not_saved_line('SARIF', e), file=sys.stderr)
            saved = False

    if output == 'html':   # additive, explicit — never implied by 'all'
        filename = f"kosty_{service_name}_{account_id}_{timestamp}.html"
        content = findings_to_html(items, datetime.now(timezone.utc))
        try:
            dest = _persist_report(content, filename, save_to, 'html', allow_outside_cwd, session=session)
            print(f"📑 HTML report saved: {dest}")
        except _save_errors() as e:
            print(not_saved_line('HTML', e), file=sys.stderr)
            saved = False
    return saved


def _empty_findings_csv():
    """Header-only CSV with the columns of a finding row."""
    from ..core.models import Finding, FindingType, Severity
    sample = Finding(check_id='', service='', resource_id='', region='', account_id='',
                     issue='', severity=Severity.LOW, finding_type=FindingType.COST).to_dict()
    return ','.join(sorted(sample.keys())) + '\r\n'