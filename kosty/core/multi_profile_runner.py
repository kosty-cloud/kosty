"""Multi-profile audit runner.

Runs kosty audit against multiple profiles from kosty.yaml in parallel,
then aggregates the results into per-profile reports and a cross-profile
summary. Useful for MSPs or anyone managing several AWS accounts with
separate credential profiles.

Each profile runs in its own thread with its own asyncio event loop —
profiles are fully isolated, so a failure in one doesn't affect the others.
"""

import asyncio
from .interrupts import run_async
import hashlib
import json
import re
import sys
import threading
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait

from .config import ConfigManager, resolve_run_settings
from .engine_scanner import EngineScanner
from .models import (PRICING_BASIS, PRICING_BASIS_LINE, deduplicated_savings, plain_sum, savings_entries,
                     total_savings_of)
from .reporter import sanitize_csv_field, _write_with_hash

# Said with the cross-profile totals (console and kosty_summary_*.json).
TOTALS_NOTE = ("A resource seen by several profiles (profiles of one account, an organization profile "
               "and a member account's) is counted once in the totals: the profiles' figures may add "
               "up to more.")


def _cross_profile_totals(results) -> tuple:
    """(issues, monthly savings) of the profiles' results, each finding counted once.

    A finding is identified by its account, region, check and resource (id or
    ARN); its largest count in one profile is kept, so findings of one profile
    are never merged together. Savings are deduplicated per physical resource
    as within a report (models.savings_entries). A finding without an account
    id, or with neither resource id nor ARN, stays the profile's own. A result
    without a reporter adds its totals.

    The savings are the profile lines (each profile's total, in cents) added one
    after the other, except for profiles that price one resource both (a saving
    above $0 in each): such profiles, linked one to the next, count their
    resources once, at most the sum of their lines. A key repeated inside one
    profile (an instance with a cost and a $0 security finding), or seen by one
    profile with a saving and by another without, deduplicates nothing: the
    totals re-rounded from the raw values then differed from the lines by a cent
    (two accounts, $1.004 each: lines $1.00 + $1.00, total $2.01).
    """
    from .registry import registry

    def region_of(item):
        # a global check (IAM, S3...) carries the profile's first region: one
        # IAM user is one resource whatever region lists the profiles have
        meta = (registry.get_check(str(item.get('check'))) or {}).get('metadata')
        return None if getattr(meta, 'region_scope', None) == 'global' else item.get('Region')

    counts, entries = {}, {}
    issues = 0
    priced = {}   # key -> the profiles that price it (a saving above $0)
    for profile, result in results.items():
        mine = entries[profile] = []
        accounts = getattr(result.get('reporter'), 'results', None)
        if not isinstance(accounts, dict):
            issues += result['total_issues']
            continue
        own, listed = {}, 0
        for account_id, services in accounts.items():
            for checks in services.values():
                for command in checks.values():
                    for item in command.get('items', []):
                        if not isinstance(item, dict):
                            continue   # counted below, as the profile's own
                        listed += 1
                        scope = next((a for a in (item.get('AccountId'), account_id) if a and a != 'current'),
                                     ('profile', profile))
                        # with neither id nor ARN: the profile's own finding,
                        # in the issues and the savings alike
                        resource = (item.get('ResourceId') or item.get('ARN')
                                    or ('unidentified', profile, listed))
                        key = (scope, region_of(item), item.get('check'), resource)
                        own[key] = own.get(key, 0) + 1
                        # priced by its ARN when it has no resource id
                        named = dict(item, ResourceId=resource, Region=region_of(item))
                        for entry_key, value in savings_entries(named):
                            entry = ((scope,) + entry_key[1:], value)
                            mine.append(entry)
                            if (value or 0) > 0:
                                priced.setdefault(entry[0], []).append(profile)
        for key, count in own.items():
            counts[key] = max(counts.get(key, 0), count)
        issues += max(result['total_issues'] - listed, 0)   # counted without their items
    # Profiles pricing one resource both, linked one to the next (a, b share one
    # resource, b, c another: a, b and c); every other profile stands alone.
    group = {profile: profile for profile in results}

    def root(profile):
        while group[profile] != profile:
            profile = group[profile]
        return profile
    for owners in priced.values():
        for other in owners[1:]:
            group[root(other)] = root(owners[0])
    members = {}
    for profile in results:
        members.setdefault(root(profile), []).append(profile)
    parts = []
    for linked in members.values():
        lines = plain_sum(results[p].get('total_savings') or 0 for p in linked)
        if len(linked) > 1:
            # each resource once, never above the lines added: rounded from the raw values
            # alone, profiles of $0.004 each sharing $0.003 of it made $0.01 of $0.00 lines
            lines = min(round(lines, 2), deduplicated_savings(e for p in linked for e in entries[p]))
        parts.append(lines)
    # the parts in profile order: with no resource priced twice, the plain sum of the lines
    return issues + sum(counts.values()), round(plain_sum(parts), 2)


def _credentials_error(profile, exc):
    """AuthenticationError (3) / AWSUnavailableError (5) for a credentials failure,
    with the message `kosty audit` prints (hints included)."""
    from .exceptions import AuthenticationError, AWSUnavailableError
    from kosty.providers.aws.session_utils import describe_credentials_error
    kind, message = describe_credentials_error(exc)
    error_type = AWSUnavailableError if kind == 'unavailable' else AuthenticationError
    return error_type(f"profile '{profile}': {message}")


def _chain_asks_mfa(manager) -> bool:
    """True when the profile's ~/.aws/config chain assumes a role with mfa_serial.

    The base profile is kosty.yaml's aws_profile, else botocore's (the
    AWS_DEFAULT_PROFILE / AWS_PROFILE environment), else "default"; its
    source_profile chain is followed (botocore prompts for the first role
    with mfa_serial in it).
    """
    try:
        import botocore.session
        core = botocore.session.Session()
        # botocore's own resolution of the profile (AWS_DEFAULT_PROFILE before
        # AWS_PROFILE), unless kosty.yaml names one.
        name = manager.get('aws_profile') or core.profile or 'default'
        profiles = core.full_config.get('profiles', {})
    except Exception:  # noqa: BLE001 - an unreadable config fails in the worker
        return False
    seen = set()
    while name and name not in seen:
        seen.add(name)
        block = profiles.get(name) or {}
        if block.get('role_arn') and block.get('mfa_serial'):
            return True
        name = block.get('source_profile')
    return False



def _completion_line(profile, total_issues, total_savings, errors) -> str:
    """"[p] ✓ Completed: N issues, $X/month", marked incomplete when checks
    failed, accounts were not scanned or the plugin loader reported errors."""
    from .engine_scanner import _failed_check_count
    errors = list(errors or [])
    incomplete = _failed_check_count(errors) + sum(
        str(e).startswith('plugin loader:') or 'account not scanned' in str(e) for e in errors)
    return (f"[{profile}] ✓ Completed: {total_issues} issues, ${total_savings:,.2f}/month"
            + (" (incomplete: see the warnings above)" if incomplete else ""))

class MultiProfileRunner:
    """Orchestrates parallel audits across all profiles defined in kosty.yaml.

    Profiles are discovered from the config file at init time unless an
    explicit list is passed. Results and errors are stored separately so
    callers can inspect partial success (some profiles failed, others didn't).
    """

    def __init__(self, config_file: Optional[str] = None, profiles: Optional[List[str]] = None):
        self.config_file = config_file
        self.results: Dict[str, Any] = {}
        self.errors: Dict[str, Any] = {}

        self.base_config = ConfigManager(config_file=config_file, profile='default')
        if profiles:
            self.profiles = profiles
        else:
            self.profiles = self.base_config.get_all_profiles()
            raw = self.base_config.raw_config
            # A config that only defines named profiles does not want an extra
            # run of the empty 'default' block with the ambient credentials.
            if raw.get('profiles') and 'default' not in raw:
                self.profiles = [p for p in self.profiles if p != 'default']
        self._group_args: Dict[str, Any] = {}
        self._warn_ignored_profile_keys()
        # Scanners of the profiles running now, cancelled on Ctrl-C.
        self._running = set()
        self._running_lock = threading.Lock()
        self._cancelled = False

    def _warn_ignored_profile_keys(self) -> None:
        """--profiles writes every profile's reports in one format and place:
        output / save_to / save_to_allow_outside of a profile block are not used
        (default: and the command line are)."""
        keys = ('output', 'save_to', 'save_to_allow_outside')
        for name, block in ((self.base_config.raw_config or {}).get('profiles') or {}).items():
            if name == 'default':
                continue  # profiles: default: is the default block (applied)
            ignored = [key for key in keys if isinstance(block, dict) and key in block]
            if ignored:
                listed = f"{', '.join(ignored[:-1])} and {ignored[-1]}" if len(ignored) > 1 else ignored[0]
                print(f"⚠️  profile '{name}': {listed} ignored by --profiles"
                      " (set them under default: or on the command line)", file=sys.stderr)

    def _run_profile_audit(self, profile: str, cli_args: Dict[str, Any], prepared=None) -> Dict[str, Any]:
        """Run a full audit for one profile and return a result dict.

        Called from a ThreadPoolExecutor worker, so it creates its own
        asyncio event loop via run_async(). Exceptions are caught and
        returned as error results rather than propagated — one broken
        profile shouldn't abort the others.
        """
        try:
            print(f"\n[{profile}] Starting audit...", file=sys.stderr)

            config_manager = ConfigManager(config_file=self.config_file, profile=profile, multi_profile=True,
                                           loaded=self.base_config.loaded)   # read once
            config_manager.quiet_auth_errors = True   # the "[profile] ✗ Failed" line says it
            if isinstance(prepared, BaseException):
                raise prepared   # the session could not be built (main thread)
            settings = resolve_run_settings(config_manager, cli_args, self._group_args)

            regions = [r for r in settings['regions'] if not config_manager.should_exclude_region(r)]
            if not regions:
                from .exceptions import ConfigValidationError
                raise ConfigValidationError(f"profile '{profile}': every region is excluded, nothing to scan")
            config_manager.scan_regions = regions   # the proxies of every scanned region (lot 188)
            session = prepared or config_manager.get_aws_session(region=regions[0])
            from .exceptions import AuthenticationError
            try:
                credentials = session.get_credentials()
                if hasattr(credentials, 'get_frozen_credentials'):
                    # Resolved now (no prompt: MFA chains are prepared in the
                    # main thread): an unreachable STS fails the profile, not
                    # every check of a "completed" scan.
                    credentials.get_frozen_credentials()
            except Exception as exc:
                # InvalidConfigError, a failing credential_process, an expired SSO
                # login, a refused role: exit 3 with the single run's message;
                # STS down: 5.
                raise _credentials_error(profile, exc) from exc
            if credentials is None:
                raise AuthenticationError(f"profile '{profile}': no AWS credentials found")
            from kosty.providers.aws import session_utils
            from .exceptions import AWSUnavailableError
            try:
                problem = session_utils.rejected_credentials(session)
            except AWSUnavailableError as exc:
                # STS throttled / unreachable: this profile fails at once (5)
                raise AWSUnavailableError(f"profile '{profile}': {exc}") from exc
            if problem:
                # As for `kosty audit`: rejected keys or an expired SSO login
                # stop the profile before its scan (exit 3).
                raise AuthenticationError(
                    f"profile '{profile}': {session_utils.credentials_problem_message(problem)}")
            scanner = EngineScanner(
                settings['organization'],
                settings['regions'],
                settings['max_workers'],
                settings['cross_account_role'],
                settings['org_admin_account_id'],
                config_manager=config_manager,
                session=session,
                debug=cli_args.get('debug', False),
                deep=cli_args.get('deep', False),
                max_accounts=settings.get('max_accounts'),
                baseline=cli_args.get('baseline'),
            )
            scanner.label = f"[{profile}] "

            with self._running_lock:
                if self._cancelled:
                    raise KeyboardInterrupt
                self._running.add(scanner)
            try:
                reporter = run_async(scanner.run_comprehensive_scan())
            finally:
                with self._running_lock:
                    self._running.discard(scanner)
            aborted = [e for e in getattr(scanner, 'errors', []) or [] if str(e).startswith('organization:')]
            if aborted:
                # The organization scan never started: a failed profile, no report.
                raise RuntimeError(aborted[0])

            total_issues = sum(
                sum(cmd['count'] for cmd in svc.values())
                for acc in reporter.results.values()
                for svc in acc.values()
            )
            # Each resource once, across services (models.total_savings_of).
            total_savings = total_savings_of(
                item
                for acc in reporter.results.values()
                for svc in acc.values()
                for cmd in svc.values()
                for item in cmd.get('items', [])
            )

            print(_completion_line(profile, total_issues, total_savings, getattr(scanner, 'errors', [])),
                  file=sys.stderr)

            return {
                'profile': profile,
                'status': 'success',
                'reporter': reporter,
                'errors': list(getattr(scanner, 'errors', []) or []),
                # refused plugins (strict mode): a general error, as for `kosty audit`
                'loader_errors': list(getattr(scanner, 'loader_errors', None) or []),
                'total_issues': total_issues,
                'total_savings': total_savings,
                'baseline_suppressed': getattr(scanner, 'baseline_suppressed', 0),
                'timestamp': datetime.now(timezone.utc).isoformat(),
            }

        except (Exception, SystemExit) as e:
            # SystemExit too: a credentials failure must fail this profile only,
            # never the whole multi-profile run.
            from .exceptions import AuthenticationError, AWSUnavailableError
            from kosty.providers.aws.error_utils import is_credential_error, mask_secrets
            text = mask_secrets(e)   # URL / proxy user info never shown nor saved (lot 188)
            reason = '; '.join(line.strip() for line in text.splitlines() if line.strip())
            print(f"[{profile}] ✗ Failed: {reason or type(e).__name__}", file=sys.stderr)
            return {
                'profile': profile,
                'status': 'error',
                'error': text,
                # exit code 3 (credentials) rather than 1 (failed profile); a configuration
                # error or STS unavailable never is, whatever its text (is_credential_error)
                'credentials': isinstance(e, AuthenticationError) or is_credential_error(e),
                # STS throttled / unreachable: exit 5 (retry later)
                'unavailable': isinstance(e, AWSUnavailableError),
                'timestamp': datetime.now(timezone.utc).isoformat(),
            }

    def _may_ask_mfa(self, profile: str, cli_args: Dict[str, Any]) -> bool:
        """True when the profile's credentials may ask an MFA code (no AWS call)."""
        try:
            manager = ConfigManager(config_file=self.config_file, profile=profile, multi_profile=True,
                                    loaded=self.base_config.loaded)
            return bool(manager.needs_mfa_token() or _chain_asks_mfa(manager))
        except (Exception, SystemExit):  # noqa: BLE001 - reported by the worker
            return False

    def _prepare_session(self, profile: str, cli_args: Dict[str, Any]):
        """The session of a profile that may ask an MFA code, built in the main thread.

        Called right before the profile gets a worker slot: its MFA prompt (a
        kosty.yaml mfa_serial, or botocore's for a ~/.aws/config role, however
        reached: aws_profile, AWS_PROFILE, a source_profile chain) runs here,
        where Ctrl-C works, and the code and the credentials are fresh when the
        scan starts. Other profiles return None and resolve their credentials
        in their worker, in parallel (STS, SSO, credential_process can be slow).
        None also when the configuration fails (the worker reports it); else
        the session, or the error that stops this profile only.
        """
        from .exceptions import AuthenticationError, AWSUnavailableError, ConfigValidationError
        try:
            manager = ConfigManager(config_file=self.config_file, profile=profile, multi_profile=True,
                                    loaded=self.base_config.loaded)
            manager.quiet_auth_errors = True
            settings = resolve_run_settings(manager, cli_args, self._group_args)
            regions = [r for r in settings['regions'] if not manager.should_exclude_region(r)]
        except (Exception, SystemExit):  # noqa: BLE001 - reported by the worker
            return None
        if not regions or not (manager.needs_mfa_token() or _chain_asks_mfa(manager)):
            return None   # no prompt possible: resolved in its worker, in parallel
        try:
            manager.scan_regions = regions   # the proxies of every scanned region (lot 188)
            session = manager.get_aws_session(region=regions[0])
            credentials = session.get_credentials()
            if credentials is None:
                return AuthenticationError(f"profile '{profile}': no AWS credentials found")
            if hasattr(credentials, 'get_frozen_credentials'):
                credentials.get_frozen_credentials()   # resolves (and prompts) now
            return session
        except (AuthenticationError, AWSUnavailableError, ConfigValidationError, SystemExit) as exc:
            return exc   # fails this profile only (retry settings botocore refuses: exit 1, not 3)
        except Exception as exc:  # noqa: BLE001 - classified: exit 5 or 3
            error = _credentials_error(profile, exc)
            error.__cause__ = exc
            return error

    def run_parallel(self, cli_args: Dict[str, Any], max_parallel: int = 3,
                     group_args: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Kick off all profile audits concurrently and wait for completion.

        max_parallel controls how many profiles run simultaneously. Keep it
        low (3-5) to avoid hitting AWS API rate limits across accounts.
        cli_args/group_args use the resolve_run_settings convention: None
        means "not given" and leaves each profile's kosty.yaml value in place.
        """
        self._group_args = group_args or {}
        print(f"\n🚀 Running audits for {len(self.profiles)} profiles in parallel (max {max_parallel} concurrent)", file=sys.stderr)
        print(f"📋 Profiles: {', '.join(self.profiles)}\n", file=sys.stderr)

        # Not a `with` block: its exit waits for every queued profile, so
        # Ctrl-C only surfaced once all of them had run.
        executor = ThreadPoolExecutor(max_workers=max_parallel)
        try:
            # Profiles that may ask an MFA code go last: the others fill the
            # slots without waiting for a code to be typed.
            asks = {profile: self._may_ask_mfa(profile, cli_args) for profile in self.profiles}
            pending = [p for p in self.profiles if not asks[p]] + [p for p in self.profiles if asks[p]]
            futures = {}
            while pending or futures:
                # A profile is prepared (main thread: MFA prompts) only when a
                # slot is free, so its code and credentials are fresh.
                while pending and len(futures) < max(1, max_parallel):
                    profile = pending.pop(0)
                    prepared = self._prepare_session(profile, cli_args)
                    futures[executor.submit(self._run_profile_audit, profile, cli_args, prepared)] = profile
                done, _ = wait(list(futures), return_when=FIRST_COMPLETED)
                for future in done:
                    profile = futures.pop(future)
                    try:
                        result = future.result()
                        if result['status'] == 'success':
                            self.results[profile] = result
                        else:
                            self.errors[profile] = result
                    except (Exception, SystemExit) as e:
                        self.errors[profile] = {
                            'profile': profile,
                            'status': 'error',
                            'error': str(e),
                            'timestamp': datetime.now(timezone.utc).isoformat(),
                        }
        except BaseException:
            # Ctrl-C: queued profiles never start; running ones are cancelled
            # (their worker threads would otherwise scan every check before
            # the interpreter could exit).
            self.cancel()
            executor.shutdown(wait=False, cancel_futures=True)
            raise
        executor.shutdown(wait=True)

        return self._generate_summary()

    def cancel(self) -> None:
        """Stop the profiles being scanned and keep any other from starting."""
        with self._running_lock:
            self._cancelled = True
            running = list(self._running)
        for scanner in running:
            scanner.cancel()

    def _generate_summary(self) -> Dict[str, Any]:
        """Aggregate totals across all successful profiles.

        A resource seen by several profiles (two profiles of one account, an
        organization profile and a member account's) is counted once in the
        totals; the per-profile lines keep each profile's own figures.
        """
        total_issues, total_savings = _cross_profile_totals(self.results)

        return {
            'timestamp': datetime.now(timezone.utc).isoformat(),
            'total_profiles': len(self.profiles),
            'successful_profiles': len(self.results),
            'failed_profiles': len(self.errors),
            'total_issues': total_issues,
            'total_savings': total_savings,
            'totals_note': TOTALS_NOTE,
            'pricing_basis': PRICING_BASIS,   # what the savings figures are
            'profiles': {
                profile: {
                    'issues': result['total_issues'],
                    'savings': result['total_savings'],
                    'timestamp': result['timestamp'],
                }
                for profile, result in self.results.items()
            },
            'errors': self.errors,
            # profiles whose scan was incomplete (failed checks, accounts not
            # scanned, refused plugins): exit 1 / 4 / 5 although they "succeeded"
            'incomplete_profiles': sorted(
                p for p, r in getattr(self, 'results', {}).items()
                if r.get('status') == 'success' and r.get('errors')),
        }

    def save_reports(self, output_format: str = 'json', output_dir: str = 'output',
                     allow_outside_cwd: bool = False) -> List[str]:
        """Write per-profile reports and a cross-profile summary to disk.

        JSON reports include the full finding list. The summary JSON is
        always written regardless of output_format — it's lightweight and
        useful for CI pipelines that just want the totals. Every file gets a
        .sha256 sidecar (reporter._write_with_hash).

        On a network share every filesystem call (resolve, mkdir, each file with
        its sidecar) runs under the timeouts of a single run's save_file (30 s,
        10 s for the mkdir): a share that stops answering after the validation
        blocked kosty forever after the scan, Ctrl-C included on a hard NFS / SMB
        mount. TimeoutError (an OSError) on expiry.

        As a single run's report, the directory and every file (each report, its
        .sha256, the summary) are confined to the current directory unless
        allow_outside_cwd, and no file is written through a symbolic link
        (storage.open_report_file): SaveLocationError.

        A file that cannot be written (or whose .sha256 cannot) does not stop the
        others: one refused .sha256 left the CSV, the other profiles and the summary
        unwritten. Each failure is collected, then ReportsNotSaved lists them all. A
        timeout still stops at once: every further write would wait for the share.
        """
        from .exceptions import SaveLocationError, SidecarNotSaved, ReportsNotSaved
        from .storage import StorageManager, confine_local_path, report_suffix
        storage = StorageManager()
        root = output_dir
        failures = []

        def blocking(call, timeout=30):
            return storage.run_blocking(call, root, timeout)

        def write(content, filename, label):
            """The name written when the report is on disk with its .sha256 (*filename*, or
            filename_2 ... when another run's report has the name: default names have a one-second
            timestamp); else None, the failure collected (raised at the end: the list of the
            files saved is not returned then). The run's first file gives the suffix the others
            try first: the reports and summary of one run share one name when it is free."""
            requested = filename
            try:
                filename = blocking(lambda: _write_with_hash(content, filename, allow_outside_cwd=allow_outside_cwd,
                                                             new_name=True, first=run_suffix[0] or 1))
            except TimeoutError:
                # stops here (each further write would wait for the share): the failures
                # collected so far are said now, the CLI says the timeout
                for failure in failures:
                    print(f"❌ {failure}", file=sys.stderr)
                raise
            except SidecarNotSaved as exc:
                failures.append(f"{label} {exc}")   # written: "<path> saved without its .sha256"
                return None
            except (OSError, SaveLocationError) as exc:
                failures.append(f"{label} not saved: {exc}")
                return None
            saved_files.append(filename)
            if run_suffix[0] is None:
                run_suffix[0] = report_suffix(requested, filename)
            return filename

        # output_dir is expand_home()'d by the CLI already; confine_local_path expands
        # only '~' and '~/...', which such a path no longer starts with.
        resolved = blocking(lambda: confine_local_path(root, allow_outside_cwd=allow_outside_cwd))
        blocking(lambda: resolved.mkdir(parents=True, exist_ok=True), 10)
        saved_files = []
        run_suffix = [None]   # the suffix of the run's first file written (1: none)
        timestamp = datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')
        output_dir = str(resolved)

        for profile, result in self.results.items():
            if result['status'] != 'success':
                continue

            reporter = result['reporter']
            reporter.attribute_savings()  # per-command figures add up to total_savings
            # Sanitise profile name for use in filenames — profiles can contain
            # arbitrary characters from kosty.yaml including path separators.
            safe_profile = self._safe_filename(profile, self.results)

            if output_format in ('json', 'all'):
                filename = f"{output_dir}/kosty_audit_{safe_profile}_{timestamp}.json"
                report_data = {
                    'profile': profile,
                    'timestamp': result['timestamp'],
                    'total_issues': result['total_issues'],
                    'total_savings': result['total_savings'],
                    'results': reporter.results,
                    # as in save_json_report: accounts scanned, not only those with findings
                    'summary': {
                        'total_accounts': (len(reporter.accounts_scanned) if reporter.accounts_scanned is not None
                                           else len(reporter.results)),
                        'accounts_with_findings': len(reporter.results),
                        'total_issues': result['total_issues'],
                    },
                    # checks / accounts that could not complete (see save_json_report)
                    'errors': list(getattr(reporter, 'scan_errors', []) or []),
                    'pricing_basis': PRICING_BASIS,   # what the savings figures are
                }
                content = json.dumps(report_data, indent=2, default=str)
                written = write(content, filename, f"[{profile}] JSON report")
                if written:
                    print(f"📄 [{profile}] JSON report: {written}", file=sys.stderr)

            if output_format in ('csv', 'all'):
                filename = f"{output_dir}/kosty_audit_{safe_profile}_{timestamp}.csv"
                csv_content = self._generate_csv_for_profile(reporter, profile)
                written = write(csv_content, filename, f"[{profile}] CSV report")
                if written:
                    print(f"📊 [{profile}] CSV report: {written}", file=sys.stderr)

            if output_format == 'junit':   # additive, explicit — never implied by 'all'
                from .output_formats import render_junit
                filename = f"{output_dir}/kosty_audit_{safe_profile}_{timestamp}.xml"
                written = write(render_junit(reporter), filename, f"[{profile}] JUnit report")
                if written:
                    print(f"🧪 [{profile}] JUnit report: {written}", file=sys.stderr)

            if output_format == 'sarif':   # additive, explicit — never implied by 'all'
                from .output_formats import render_sarif
                filename = f"{output_dir}/kosty_audit_{safe_profile}_{timestamp}.sarif"
                written = write(render_sarif(reporter), filename, f"[{profile}] SARIF report")
                if written:
                    print(f"🛡️  [{profile}] SARIF report: {written}", file=sys.stderr)

            if output_format == 'html':   # additive, explicit — never implied by 'all'
                from .output_formats import render_html
                filename = f"{output_dir}/kosty_audit_{safe_profile}_{timestamp}.html"
                written = write(render_html(reporter), filename, f"[{profile}] HTML report")
                if written:
                    print(f"📑 [{profile}] HTML report: {written}", file=sys.stderr)

        summary_file = f"{output_dir}/kosty_summary_{timestamp}.json"
        summary = json.dumps(self._generate_summary(), indent=2, default=str)
        written = write(summary, summary_file, "Summary report")
        if written:
            print(f"\n📋 Summary report: {written}", file=sys.stderr)
        if failures:
            raise ReportsNotSaved(failures)

        return saved_files

    @staticmethod
    def _safe_filename(profile: str, profiles=()) -> str:
        """Filesystem-safe, collision-free form of a profile name.

        Characters outside [\\w-] become '_'. When that changes the name, or when
        another of *profiles* differs only by case ('Prod' / 'prod' are one file
        on macOS and Windows), a short hash of the original is appended.
        """
        safe = re.sub(r'[^\w-]', '_', profile)
        clash = any(other != profile and re.sub(r'[^\w-]', '_', other).lower() == safe.lower()
                    for other in profiles)
        if safe != profile or clash:
            # surrogatepass: a lone surrogate (a name that is not UTF-8, refused by
            # ConfigManager) hashes instead of raising UnicodeEncodeError
            safe = f"{safe}_{hashlib.sha256(profile.encode('utf-8', 'surrogatepass')).hexdigest()[:8]}"
        return safe

    def _generate_csv_for_profile(self, reporter, profile: str) -> str:
        """Build a CSV string from a reporter's results for one profile.

        One row per service/command pair. Resource IDs are the first 5
        findings for that group — enough for a quick spreadsheet review.
        Written with the csv module so commas / quotes in profile or
        resource names cannot shift the columns.
        """
        import csv
        import io
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(['Profile', 'Account', 'Service', 'Command', 'Count', 'Monthly Savings',
                         'Annual Savings', 'Resource IDs'])
        reporter.attribute_savings()  # rows add up to the deduplicated total
        for account_id, services in reporter.results.items():
            for service, checks in services.items():
                for check_name, check_data in checks.items():
                    monthly = check_data.get('monthly_savings', 0)
                    resource_ids = '; '.join(
                        str(item.get('ResourceId') or item.get('resource_id', 'unknown'))
                        for item in check_data.get('items', [])[:5]
                    )
                    writer.writerow([
                        sanitize_csv_field(profile), sanitize_csv_field(account_id),
                        sanitize_csv_field(service), sanitize_csv_field(check_name),
                        check_data.get('count', 0), f'${monthly:.2f}', f'${monthly * 12:.2f}',
                        sanitize_csv_field(resource_ids),
                    ])
        return buf.getvalue()

    def print_summary(self) -> None:
        """Print a formatted cross-profile summary table to stdout."""
        summary = self._generate_summary()

        print("\n" + "=" * 70)
        print("MULTI-PROFILE AUDIT SUMMARY")
        print("=" * 70)
        print(f"Total Profiles: {summary['total_profiles']}")
        print(f"Successful: {summary['successful_profiles']}")
        print(f"Failed: {summary['failed_profiles']}")
        incomplete = summary.get('incomplete_profiles') or sorted(
            p for p, r in getattr(self, 'results', {}).items()
            if r.get('status') == 'success' and r.get('errors'))
        if incomplete:
            print(f"⚠️  Incomplete: {len(incomplete)} profile(s) ({', '.join(incomplete)}): checks, accounts "
                  f"or plugins could not run, see their warnings")
        print(f"\nTotal Issues: {summary['total_issues']}")
        print(f"Total Savings: ${summary['total_savings']:,.2f}/month (${summary['total_savings'] * 12:,.2f}/year)")
        if summary['total_savings'] > 0:
            print(PRICING_BASIS_LINE)   # us-east-1 prices, whatever the region
        if summary['total_profiles'] > 1:
            print(TOTALS_NOTE)
        print("\n" + "-" * 70)
        print(f"{'Profile':<20} {'Issues':<10} {'Monthly Savings':<20}")
        print("-" * 70)

        for profile, data in summary['profiles'].items():
            print(f"{profile:<20} {data['issues']:<10} ${data['savings']:>10,.2f}/month")

        if summary['errors']:
            print("\n" + "-" * 70)
            print("ERRORS:")
            for profile, error in summary['errors'].items():
                reason = '; '.join(line.strip() for line in str(error.get('error', '')).splitlines() if line.strip())
                print(f"  [{profile}] {reason or 'Unknown error'}")

        print("=" * 70 + "\n")
