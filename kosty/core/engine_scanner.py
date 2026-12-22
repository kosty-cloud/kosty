"""Engine-based scanner — the execution path for `kosty audit`.

Orchestrates the full scan lifecycle: plugin loading, check execution,
progress display, and result aggregation into CostOptimizationReporter.
This is the only scanner in v3.0.0 — the legacy ComprehensiveScanner
has been removed.

Notes on boto3 timeouts:
    The engine gives every client a botocore Config (config.build_boto_config):
    60-second connect and read timeouts and 3 retries after the first attempt
    ('standard' retry mode) by default — so a single stuck API call can hold
    a thread for several minutes before giving up.

    In practice this is rarely a problem: AWS endpoints are fast and the
    ThreadPoolExecutor keeps other checks running in parallel. If you hit
    a slow account (e.g. a region with degraded service), the affected
    checks will eventually time out and their errors will appear in
    ScanResult.errors.

    To tune this, set the connect_timeout/read_timeout/max_retries keys in
    kosty.yaml (see config.build_boto_config and docs/CONFIGURATION.md), the
    AWS_DEFAULT_SOCKET_TIMEOUT environment variable, or a custom botocore
    Config object before running Kosty.

Notes on temporary credential lifecycle:
    Cross-account sessions created by _assume_role() are not explicitly
    revoked at the end of the scan. They expire naturally when
    duration_seconds elapses (default 3600s, capped at 43200s).

    If you need to invalidate a session early — for example after an
    incident — use sts:RevokeSession or rotate the role's trust policy.
    The session tokens themselves are not stored to disk; they live only
    in memory for the duration of the scan.
"""

import sys
import asyncio
from concurrent.futures import ThreadPoolExecutor
from typing import List

import boto3

from kosty.providers.aws.error_utils import describe_error, mask_secrets, refuse_html_pages
from .engine import ScanEngine
from .registry import registry
from .reporter import CostOptimizationReporter
from .models import Finding, ScanResult
from .scan_progress import SingleAccountProgress, MultiAccountProgress


# Loader / registry warnings already printed by this process.
_PRINTED_WARNINGS: set = set()



def _failed_check_count(errors) -> int:
    """Checks that failed (one per check and region), not accounts not scanned."""
    from .exit_codes import failed_check_count
    return failed_check_count(errors)


def _print_completion(kind: str, total: int, errors, label: str = '') -> None:
    """The closing banner: not "completed" with a clean ✅ when checks failed
    or accounts could not be scanned. *label* names the --profiles profile."""
    from .exit_codes import NOT_SCANNED_MARKER
    failed = _failed_check_count(errors)
    accounts = sum(NOT_SCANNED_MARKER in str(e) for e in errors or [])
    loader_errors = [str(e) for e in errors or [] if str(e).startswith('plugin loader:')]
    loader = len(loader_errors)
    problems = ([f"{failed} check(s) could not run or were incomplete"] if failed else []) \
        + ([f"{accounts} account(s) not scanned"] if accounts else []) \
        + (["every plugin refused by the plugin loader (strict mode)"]
           if any('Refused all plugins' in e for e in loader_errors)
           else [f"{loader} plugin loader error(s) (see ❌ above)"] if loader else [])
    print("\n" + "=" * 60)
    if problems:
        print(f"⚠️  {label}{kind} scan completed: {'; '.join(problems)}")
        print(f"📊 {label}Issues found by the checks that completed: {total}")
    else:
        print(f"✅ {label}{kind} scan completed!")
        print(f"📊 {label}Total issues found: {total}")
    print("=" * 60)

class EngineScanner:
    """Bridges the CLI audit command and the ScanEngine.

    Handles the parts ScanEngine doesn't care about: plugin loading,
    progress display, org account discovery, cross-account role assumption,
    and feeding results into the reporter. ScanEngine just runs checks.
    """

    def __init__(
        self,
        organization: bool,
        regions: List[str],
        max_workers: int,
        cross_account_role: str = 'OrganizationAccountAccessRole',
        org_admin_account_id: str = None,
        config_manager=None,
        session=None,
        debug: bool = False,
        deep: bool = False,
        max_accounts: int = None,
        load_plugins: bool = True,
        baseline=None,
    ):
        """Set up the scanner, reporter, and engine, then load plugins.

        org_admin_account_id is only needed when the current credentials
        don't have Organizations:ListAccounts — pass the management account
        ID and the scanner will assume a role there first.

        deep enables checks registered with requires_deep and the extra API
        calls some checks make under --deep (e.g. SimulatePrincipalPolicy).

        baseline is a set of finding fingerprints (core.baseline) to suppress:
        findings already in it are dropped before the reporter sees them, so only
        new findings are reported — the same place and spirit as `exclude.arns`.
        """
        self.organization = organization
        regions = regions if isinstance(regions, list) else [regions]
        if config_manager:
            regions = [r for r in regions if not config_manager.should_exclude_region(r)]
        self.regions = regions
        self.max_workers = max_workers
        # Organization scans: accounts at once (each with max_workers threads),
        # on an executor of their own instead of asyncio's shared default one.
        from .config import DEFAULT_MAX_ACCOUNTS
        configured = config_manager.get('max_accounts') if config_manager else None
        self.max_accounts = max_accounts or configured or min(max_workers, DEFAULT_MAX_ACCOUNTS)
        self.cross_account_role = cross_account_role
        self.org_admin_account_id = org_admin_account_id
        self.config_manager = config_manager
        self.session = session
        self.debug = debug
        self.deep = deep
        self.errors: List[str] = []  # check errors from the last scan (ScanResult.errors)
        self.baseline = frozenset(baseline) if baseline else frozenset()
        self.baseline_suppressed = 0   # findings dropped because they were in the baseline
        self.label = ''   # "[profile] " under --profiles: its lines interleave with the others
        self.strict_plugins = bool(config_manager.get('strict_plugins', False)) if config_manager else False

        self.reporter = CostOptimizationReporter()
        self.reporter.set_scan_context(organization, org_admin_account_id)

        self._engine = ScanEngine(max_workers=max_workers)
        if load_plugins:
            self._load_plugins()

    def _load_plugins(self):
        """Load native plugins from providers/aws/services/.

        Loader warnings (e.g. a plugin missing from the manifest) are routed
        to stderr so they surface outside --debug.
        """
        from . import loader
        plugins_dir = loader.native_plugins_dir()
        # Not skipped when it is no directory (kosty run from a zip): the loader
        # says so, a loader error (exit 1), instead of a clean scan of 0 checks.
        self._engine.load_plugins(plugins_dir, debug=self.debug, strict=self.strict_plugins)
        self._engine.require_checks(plugins_dir)
        # --profiles loads the plugins once per profile: each warning once.
        messages = ([f"❌ plugin loader: {e}" for e in self._engine.loader_errors]
                    + [f"⚠️  plugin loader: {w}" for w in self._engine.loader_warnings]
                    + [f"⚠️  registry: {w}" for w in registry.warnings])
        for message in messages:   # a refused plugin is named, not only counted
            if message not in _PRINTED_WARNINGS:
                _PRINTED_WARNINGS.add(message)
                print(message, file=sys.stderr)

    async def run_comprehensive_scan(self) -> CostOptimizationReporter:
        """Run all registered checks and return a populated reporter."""
        print(f"🚀 {self.label}KOSTY - AWS Cost Optimization Comprehensive Scan")
        print("=" * 60)

        if self.organization and not await self._validate_organization_access():
            print(f"\n🛑 {self.label}Scan aborted due to access validation failure", file=sys.stderr)
            self.errors.append(f"organization: access validation failed{self._org_failure_suffix()}")
            return self.reporter

        excluded = []
        if self.config_manager:
            all_services = sorted(set(
                c['metadata'].service
                for c in registry.get_checks_by_provider('aws')
            ))
            excluded = [
                s for s in all_services
                if self.config_manager.should_exclude_service(s)
            ]
            if excluded:
                print(f"⚠️  {self.label}{', '.join(s.upper() for s in excluded)} service(s) excluded by config")

        active_services = set(
            c['metadata'].service
            for c in ScanEngine.select_checks('aws', exclude_services=excluded)
        )

        print("🔍 What will be scanned:")
        print("  • Cost optimization opportunities across all services")
        print("  • Security vulnerabilities and misconfigurations")
        print("")
        print(f"📊 {self.label}Services to scan: {len(active_services)}")
        print(f"🌍 {self.label}Regions: {', '.join(self.regions)}")
        print(f"🏢 {self.label}Scope: {'Organization-wide' if self.organization else 'Single account'}")
        print(f"⚡ {self.label}Parallel workers: {self.max_workers}")
        if self.organization:
            print(f"🏢 {self.label}Accounts in parallel: {self.max_accounts}")
        print("=" * 60)

        if self.organization:
            await self._run_organization_scan(excluded)
        else:
            await self._run_single_account_scan(excluded)

        return self.reporter

    async def _run_single_account_scan(self, excluded_services: List[str]):
        """Run engine against a single account."""
        session = self.session or boto3.Session()

        checks = ScanEngine.select_checks('aws', exclude_services=excluded_services)
        total_checks = self._count_check_runs(checks)

        progress = SingleAccountProgress(total_checks, debug=self.debug)

        loop = asyncio.get_running_loop()
        try:
            result = await loop.run_in_executor(
                None,
                lambda: self._engine.run(
                    session=session,
                    regions=self.regions,
                    exclude_services=excluded_services,
                    deep=self.deep,
                    config_manager=self.config_manager,
                    on_check_complete=progress.update,
                    debug=self.debug,
                )
            )
        except (KeyboardInterrupt, asyncio.CancelledError):
            self._engine.cancel()  # the engine thread never sees Ctrl-C itself
            raise

        progress.finish()

        # Counted after exclude.arns, like the summary report.
        findings = self._feed_reporter(result.findings)

        self.errors = list(result.errors)
        self.reporter.scan_errors = list(self.errors)
        try:
            from kosty.providers.aws.session_utils import get_account_id
            self.reporter.accounts_scanned = [get_account_id(session)]
        except Exception:
            pass  # unknown: the report falls back to the accounts with findings
        if self.debug and result.errors:
            print(f"\n[DEBUG] {self.label}{len(result.errors)} check error(s):", file=sys.stderr)
            for err in result.errors:
                print(f"[DEBUG]   ✗ {self.label}{err}", file=sys.stderr)
        elif _failed_check_count(result.errors):
            from .exit_codes import errors_hint
            print(
                f"\n⚠️  {self.label}{_failed_check_count(result.errors)} check(s) could not complete or returned"
                f" partial results{errors_hint(result.errors)}; re-run with --debug for per-check details.",
                file=sys.stderr,
            )

        _print_completion("Comprehensive", len(findings), result.errors, self.label)

    async def _run_organization_scan(self, excluded_services: List[str]):
        """Run engine across all organization accounts."""
        session = self.session or boto3.Session()

        accounts = await self._list_org_accounts(session)
        if self.config_manager:
            accounts = [
                a for a in accounts
                if not self.config_manager.should_exclude_account(a)
            ]
        if not accounts:
            # No account, or every account excluded: an error (exit 1), as on
            # the per-service path (after a listing failure, already printed)
            if not getattr(self, '_org_failure', None):
                print(f"❌ {self.label}No account to scan in the organization (none found, or all excluded)",
                      file=sys.stderr)
            self.errors.append(f"organization: no account to scan{self._org_failure_suffix()}")
            return

        checks = ScanEngine.select_checks('aws', exclude_services=excluded_services)
        total_checks = self._count_check_runs(checks)

        print(f"\n📋 {self.label}Scanning {len(accounts)} accounts...\n")
        progress = MultiAccountProgress(accounts, total_checks, debug=self.debug)

        semaphore = asyncio.Semaphore(self.max_accounts)
        executor = ThreadPoolExecutor(max_workers=self.max_accounts, thread_name_prefix='kosty-account')
        all_findings: List[Finding] = []
        caller_account = await self._caller_account(session)
        scanned: List[str] = []

        async def scan_account(account_id: str):
            """Scan one account under the org semaphore and return its findings."""
            async with semaphore:
                try:
                    assumed_session = await self._session_for(session, account_id, caller_account)
                    loop = asyncio.get_running_loop()
                    try:
                        result = await loop.run_in_executor(
                            executor,
                            lambda s=assumed_session, a=account_id: self._engine.run(
                                session=s,
                                regions=self.regions,
                                exclude_services=excluded_services,
                                include_loader_errors=False,
                                deep=self.deep,
                                config_manager=self.config_manager,
                                on_check_complete=lambda svc, aid=a: progress.update(aid),
                                debug=self.debug,
                            )
                        )
                    except (KeyboardInterrupt, asyncio.CancelledError):
                        self._engine.cancel()  # the engine thread never sees Ctrl-C itself
                        raise
                    self.errors.extend(f"{account_id}: {err}" for err in result.errors)
                    scanned.append(account_id)
                    if self.debug and result.errors:
                        for err in result.errors:
                            print(f"[DEBUG]   ✗ {self.label}{account_id}: {err}", file=sys.stderr)
                    return result.findings
                except Exception as e:
                    # e.g. AssumeRole denied: the account was not scanned at all,
                    # which must count as an error, not as "0 issues".
                    print(f"  ✗ {self.label}{account_id}: {mask_secrets(e)}", file=sys.stderr)
                    self.errors.append(f"{account_id}: account not scanned: {describe_error(e)}")
                    return []

        # once, not once per account; named as such (not a failed check)
        self.errors.extend(f"plugin loader: {e}" for e in self._engine.loader_errors)
        tasks = [scan_account(acc) for acc in accounts]
        try:
            results = await asyncio.gather(*tasks, return_exceptions=True)
        finally:
            executor.shutdown(wait=False, cancel_futures=True)

        progress.finish()

        for r in results:
            if isinstance(r, list):
                all_findings.extend(r)

        all_findings = self._feed_reporter(all_findings)
        self.reporter.accounts_scanned = sorted(scanned)
        self.reporter.scan_errors = list(self.errors)

        failed_checks = _failed_check_count(self.errors)
        if failed_checks and not self.debug:
            # accounts not scanned are listed above ("✗ <account>"), not counted as checks
            from .exit_codes import errors_hint
            print(
                f"\n⚠️  {self.label}{failed_checks} check(s) could not complete or returned partial"
                f" results{errors_hint(self.errors)}; re-run with --debug for per-check details.",
                file=sys.stderr,
            )

        _print_completion("Organization", len(all_findings), self.errors, self.label)

    @property
    def loader_errors(self) -> List[str]:
        """Plugin loading errors (strict mode refusals, integrity failures)."""
        return list(self._engine.loader_errors)

    def _count_check_runs(self, checks: list) -> int:
        """Return how many check executions the progress bar should expect.

        Deep-only checks count only when --deep is set; global checks run
        once, regional checks once per region.
        """
        if not self.deep:
            checks = [c for c in checks if not c['metadata'].requires_deep]
        global_checks = [c for c in checks if c['metadata'].region_scope == 'global']
        regional_checks = [c for c in checks if c['metadata'].region_scope != 'global']
        return len(regional_checks) * len(self.regions) + len(global_checks)

    async def run_service_across_organization(
        self,
        service: str = None,
        check_id: str = None,
        finding_type=None,
        **kwargs,
    ) -> ScanResult:
        """Run a per-service check set in every member account.

        This is the organization path of `kosty <service> ... --organization`
        and `kosty ai ... --organization`. It reuses the access validation,
        account listing, account exclusions and AssumeRole logic of
        `kosty audit --organization`, then calls ScanEngine.run_service once
        per account. Errors are prefixed with the account ID.
        """
        result = ScanResult()
        if not await self._validate_organization_access():
            print(f"\n🛑 {self.label}Organization scan aborted: access validation failed", file=sys.stderr)
            result.errors.append(f"organization: access validation failed{self._org_failure_suffix()}")
            return result

        session = self.session or boto3.Session()
        accounts = await self._list_org_accounts(session)
        if self.config_manager:
            accounts = [a for a in accounts if not self.config_manager.should_exclude_account(a)]
        if not accounts:
            result.errors.append(f"organization: no account to scan{self._org_failure_suffix()}")
            return result

        print(f"\n📋 Scanning {len(accounts)} accounts...", file=sys.stderr)
        semaphore = asyncio.Semaphore(self.max_accounts)
        executor = ThreadPoolExecutor(max_workers=self.max_accounts, thread_name_prefix='kosty-account')
        caller_account = await self._caller_account(session)

        async def scan_account(account_id: str):
            """Scan one member account under the org semaphore."""
            async with semaphore:
                try:
                    assumed_session = await self._session_for(session, account_id, caller_account)
                    loop = asyncio.get_running_loop()
                    try:
                        account_result = await loop.run_in_executor(
                            executor,
                            lambda s=assumed_session: self._engine.run_service(
                                s, self.regions,
                                service=service,
                                check_id=check_id,
                                finding_type=finding_type,
                                config_manager=self.config_manager,
                                debug=self.debug,
                                include_loader_errors=False,
                                **kwargs,
                            )
                        )
                    except (KeyboardInterrupt, asyncio.CancelledError):
                        self._engine.cancel()  # the engine thread never sees Ctrl-C itself
                        raise
                    return account_id, account_result
                except Exception as e:
                    failed = ScanResult()
                    failed.errors.append(f"account not scanned: {describe_error(e)}")
                    return account_id, failed

        result.errors.extend(f"plugin loader: {e}" for e in self._engine.loader_errors)   # not a failed check
        try:
            account_results = await asyncio.gather(*(scan_account(a) for a in accounts))
        finally:
            executor.shutdown(wait=False, cancel_futures=True)
        # summary.total_accounts of the report: the accounts actually scanned
        result.accounts_scanned = sum(
            not any('account not scanned' in str(e) for e in account_result.errors)
            for _account_id, account_result in account_results)
        for account_id, account_result in account_results:
            result.findings.extend(account_result.findings)
            for error in account_result.errors:
                message = f"{account_id}: {error}"
                if message not in result.errors:
                    result.errors.append(message)
        return result

    def _feed_reporter(self, findings: List[Finding]):
        """Group findings by (account, service) and push into the reporter.

        The reporter expects add_results(service, command, items, account_id).
        We use 'audit' as the command name so the reporter's summary logic
        treats all findings as coming from a full audit run.
        """
        if self.config_manager:
            kept = [
                f for f in findings
                if not (f.arn and self.config_manager.should_exclude_arn(f.arn))
            ]
            if self.debug:
                excluded = len(findings) - len(kept)
                if excluded:
                    print(f"[DEBUG] {self.label}excluded {excluded} finding(s) by ARN", file=sys.stderr)
            findings = kept

        baseline = getattr(self, 'baseline', None)   # may be unset (tests build via __new__)
        if baseline:
            from .baseline import finding_fingerprint
            # str()-coerce each field exactly as baseline.identity_of does: a field is
            # never None in a shipped check, but a third-party plugin could leave one unset,
            # and the write/dict path already coerces — so both sides must agree (and not crash).
            kept = [
                f for f in findings
                if finding_fingerprint(str(f.check_id or ''), str(f.account_id or ''),
                                       str(f.region or ''), str(f.arn or f.resource_id or ''))
                not in baseline
            ]
            self.baseline_suppressed = getattr(self, 'baseline_suppressed', 0) + len(findings) - len(kept)
            findings = kept

        grouped: dict = {}
        for f in findings:
            key = (f.account_id or 'current', f.service.lower())
            grouped.setdefault(key, []).append(f.to_dict())

        for (account_id, service), items in grouped.items():
            self.reporter.add_results(service, 'audit', items, account_id)
        return findings

    async def _validate_organization_access(self) -> bool:
        """Validate organization access before starting scan."""
        try:
            validation_session = await self._org_session(self.session or boto3.Session())

            org_client = validation_session.client('organizations', config=self._boto_config(validation_session))
            refuse_html_pages(org_client)   # a proxy's 200 page is no account list
            loop = asyncio.get_running_loop()
            await loop.run_in_executor(None, org_client.list_accounts)
            return True
        except Exception as e:
            error_msg = mask_secrets(e)   # URL / proxy user info never printed (lot 188)
            # The type too: str(EndpointConnectionError) carries no code, and the
            # exit code (5 when AWS could not answer) is read from this text.
            self._org_failure = describe_error(e)
            print(f"\n❌ {self.label}Organization access validation failed:", file=sys.stderr)
            if getattr(e, 'operation_name', '') == 'AssumeRole':
                # the role into --org-admin-account-id, not the Organizations API
                role = f"role/{self.cross_account_role} in account {self.org_admin_account_id}"
                print(f"   • Could not assume {role}: {' '.join(error_msg.split())}", file=sys.stderr)
            elif "AWSOrganizationsNotInUseException" in error_msg:
                print("   • Your account is not a member of an organization", file=sys.stderr)
            elif "AccessDenied" in error_msg:
                print("   • Insufficient permissions to access Organizations API", file=sys.stderr)
            else:
                print(f"   • {error_msg}", file=sys.stderr)
            return False

    async def _list_org_accounts(self, session) -> List[str]:
        """List all active accounts in the organization."""
        try:
            org_session = await self._org_session(session)

            org_client = org_session.client('organizations', config=self._boto_config(org_session))
            refuse_html_pages(org_client)   # a proxy's 200 page is no account list
            accounts = []
            paginator = org_client.get_paginator('list_accounts')
            for page in paginator.paginate():
                for acc in page['Accounts']:
                    # `Status` is retired (September 2026) in favour of `State`.
                    if (acc.get('State') or acc.get('Status')) == 'ACTIVE':
                        accounts.append(acc['Id'])
            return accounts
        except Exception as e:
            self._org_failure = describe_error(e)
            print(f"❌ {self.label}Failed to list accounts: {mask_secrets(e)}", file=sys.stderr)
            return []

    async def _org_session(self, session):
        """Session that lists the organization: the admin account's, or the caller's own.

        --org-admin-account-id set to the caller's own (management) account
        must not assume a role into itself (that usually fails and aborted
        the scan).
        """
        if not self.org_admin_account_id:
            return session
        if await self._caller_account(session) == self.org_admin_account_id:
            return session
        return await self._assume_role(session, self.org_admin_account_id)

    def _boto_config(self, session=None):
        """kosty.yaml timeouts and retries for the Organizations clients too, with the
        environment's AWS_MAX_ATTEMPTS and the profile's retry_mode, as the check clients."""
        from .config import build_boto_config
        from kosty.providers.aws.boto_session import _aws_max_attempts_set, _profile_retry_mode
        if session is None:
            return build_boto_config(self.config_manager)
        return build_boto_config(self.config_manager, _profile_retry_mode(session),
                                 aws_max_attempts=_aws_max_attempts_set(session))

    def cancel(self) -> None:
        """Stop scheduling checks (Ctrl-C from a caller running this scan in a thread)."""
        self._engine.cancel()

    def _org_failure_suffix(self) -> str:
        """': <cause>' of the last organization failure, so exit codes 3 / 4 apply."""
        failure = getattr(self, '_org_failure', None)
        return f": {failure}" if failure else ""

    async def _assume_role(self, session, account_id: str):
        """Assume cross-account role and return new session.

        The role ARN uses the caller's partition (aws, aws-us-gov, aws-cn), so
        organization scans work outside the commercial partition.
        """
        from kosty.providers.aws.session_utils import get_partition
        loop = asyncio.get_running_loop()
        partition = await loop.run_in_executor(None, get_partition, session)
        region = self.regions[0] if self.regions else None
        # account_id from Organizations is always 12 digits, but sanitise
        # anyway to match the same pattern used for profile names in config.py.
        from .config import role_session_name
        from kosty.providers.aws.assume import assumed_session
        config = self.config_manager
        # A role assumed from a role session is capped at one hour by AWS
        # (role chaining); the credentials refresh themselves past that.
        duration = min(int(config.get('duration_seconds', 3600) if config else 3600), 3600)
        external_id = config.get('external_id') if config else None
        return await loop.run_in_executor(
            None,
            lambda: assumed_session(
                session, f'arn:{partition}:iam::{account_id}:role/{self.cross_account_role}',
                role_session_name(account_id), region, duration, external_id=external_id,
            )
        )

    async def _session_for(self, session, account_id: str, caller_account: str):
        """The current session for the caller's own account, an assumed one otherwise.

        The management account has no OrganizationAccountAccessRole by default,
        so assuming it failed and the account was reported "not scanned".
        """
        if caller_account and account_id == caller_account:
            return session
        return await self._assume_role(session, account_id)

    async def _caller_account(self, session) -> str:
        from kosty.providers.aws.session_utils import get_account_id
        try:
            return await asyncio.get_running_loop().run_in_executor(None, get_account_id, session)
        except Exception:
            return ''
