"""Scan Engine — the importable core of Kosty.

This is what the Pro version imports. It orchestrates check discovery,
execution, and result aggregation without any CLI dependency.

Usage (programmatic):
    from kosty.core.engine import ScanEngine

    engine = ScanEngine()
    engine.load_plugins('providers/aws/services')
    engine.load_plugins('/opt/kosty-pro/plugins')  # optional premium path

    results = engine.run(
        session=boto3.Session(),
        regions=['eu-west-3'],
        services=['iam', 's3'],  # optional filter
    )
"""

from typing import List, Optional, Dict, Any
import re
import threading
from concurrent.futures import ThreadPoolExecutor

from .config import DEFAULT_MAX_WORKERS
from .registry import registry
from .loader import PluginLoader
from .models import Finding, FindingType, ScanResult


class ScanCancelled(KeyboardInterrupt):
    """The scan was interrupted (Ctrl-C); a KeyboardInterrupt for callers."""



def _without_global_duplicates(findings, regions=()):
    """One finding per (check, global resource, issue).

    A regional check can report a global resource (an S3 bucket, an IAM role:
    no region in its ARN) from every region that uses it, e.g. one training
    bucket of custom models in two regions (bedrock-010): the same finding.
    The one of the first requested region is kept (checks finish in any
    order: the kept region changed from run to run); the order is unchanged.
    """
    order = {region: i for i, region in enumerate(regions or [])}

    def key(finding):
        arn = str(getattr(finding, 'arn', '') or '')
        parts = arn.split(':', 5)
        if len(parts) == 6 and parts[0] == 'arn' and not parts[3]:
            return (getattr(finding, 'check_id', ''), getattr(finding, 'account_id', ''), arn,
                    getattr(finding, 'resource_id', ''), getattr(finding, 'issue', ''))
        return None

    best = {}
    for index, finding in enumerate(findings):
        k = key(finding)
        if k is None:
            continue
        region = getattr(finding, 'region', '')
        rank = (order.get(region, len(order)), index)
        if k not in best or rank < best[k][0]:
            best[k] = (rank, region)
    # Only the copies from OTHER regions are dropped: two findings of one
    # region (two access keys of one user: same ARN, same text) both stay.
    return [f for f in findings if key(f) is None or getattr(f, 'region', '') == best[key(f)][1]]


# Replaces CONTAINED_SUFFIX when AWS answered no check of the scan (exit 5).
UNREACHABLE_SUFFIX = "(check failed: AWS answered no check of the scan)"
_ACCOUNT_PREFIX = re.compile(r'^(\d{12}): ')


def _as_unreachable_scan(errors):
    """*errors* once AWS answered no check of the scan: the contained "AWS
    could not answer" errors become failed checks (exit 5).

    A contained error leaves the exit code at 0 when AWS answered a call of
    the scan (Bedrock in a region without a Bedrock endpoint, one throttled
    bucket): the rest was scanned. When AWS answered no call of any check (no
    network, every endpoint down, failing or throttling), nothing was scanned:
    the checks failed, they did not "find no issue" (the public-exposure rule,
    per section, made scan-wide).
    """
    from kosty.providers.aws.error_utils import CONTAINED_SUFFIX
    from .exit_codes import is_unreachable_error
    return [str(e)[:-len(CONTAINED_SUFFIX)] + UNREACHABLE_SUFFIX
            if str(e).endswith(CONTAINED_SUFFIX) and is_unreachable_error(e) else e
            for e in errors]


def unanswered_accounts(errors) -> set:
    """Accounts ('' outside an organization scan) whose scan AWS answered no check of."""
    return {match.group(1) if match else ''
            for match in (_ACCOUNT_PREFIX.match(str(e)) for e in errors if str(e).endswith(UNREACHABLE_SUFFIX))}


def restore_contained(errors, accounts):
    """*errors* with the failures of _as_unreachable_scan contained again for
    *accounts*: one command made of several scans (`kosty ai audit`: Bedrock,
    then SageMaker) that AWS answered in one of them was not unreachable."""
    from kosty.providers.aws.error_utils import CONTAINED_SUFFIX
    restored = []
    for error in errors:
        text = str(error)
        match = _ACCOUNT_PREFIX.match(text)
        if text.endswith(UNREACHABLE_SUFFIX) and (match.group(1) if match else '') in accounts:
            error = text[:-len(UNREACHABLE_SUFFIX)] + CONTAINED_SUFFIX
        restored.append(error)
    return restored


class ScanEngine:
    """Core scan orchestrator. Provider-agnostic.

    The engine doesn't know about AWS, boto3, or any specific service.
    It delegates to registered checks and collects standardized Findings.
    """

    def __init__(self, max_workers: int = DEFAULT_MAX_WORKERS):
        self._loader = PluginLoader()
        self._max_workers = max_workers
        self._cancelled = threading.Event()

    def cancel(self) -> None:
        """Stop the scan: queued checks are skipped, running ones finish.

        Called on Ctrl-C by the asyncio scanner, whose engine runs in an
        executor thread that never sees the KeyboardInterrupt itself.
        """
        self._cancelled.set()

    def load_plugins(self, path: str, debug: bool = False, strict: bool = False) -> int:
        """Load plugins from a directory. Checks self-register on import.

        Args:
            path: Directory containing plugin modules.
            debug: Forward to PluginLoader for per-module load output.
            strict: When True, refuse plugins absent from the manifest.

        Returns:
            Number of modules loaded.
        """
        loaded = self._loader.load_directory(path, debug=debug, strict=strict)
        # Attach CIS/FSBP control ids to the checks that map to them (axis B).
        # Metadata-only and idempotent: findings carry their compliance_ids via
        # _run_check, which copies metadata.compliance_ids onto findings that do
        # not set their own. A check that declares its own mapping keeps it.
        from kosty.core.compliance import apply_to_registry
        apply_to_registry(registry)
        return loaded

    def require_checks(self, path: str, provider: str = "aws") -> None:
        """A loader error when no *provider* check is registered (PluginLoader.require_checks)."""
        self._loader.require_checks(path, provider)


    def run(
        self,
        session: Any,
        regions: List[str],
        services: Optional[List[str]] = None,
        provider: str = "aws",
        deep: bool = False,
        config_manager: Any = None,
        on_check_complete=None,
        debug: bool = False,
        exclude_services: Optional[List[str]] = None,
        include_loader_errors: bool = True,
        **kwargs,
    ) -> ScanResult:
        """Execute all registered checks and return aggregated results.

        Args:
            session: Provider session (e.g., boto3.Session).
            regions: List of regions to scan.
            services: Optional filter — only run checks for these services.
            provider: Provider name filter (default: "aws").
            deep: Whether to run checks that require --deep.
            config_manager: Optional config manager for thresholds/exclusions.
            on_check_complete: Optional callback(service: str) called after
                               each check completes. Used for progress display.
            exclude_services: Optional list of services whose checks must not
                               run at all (kosty.yaml ``exclude.services``).
                               Compared case/separator-insensitively.

        Returns:
            ScanResult with all findings and any errors.
        """
        result = ScanResult()
        checks = self.select_checks(provider, services, exclude_services)

        if not deep:
            checks = [c for c in checks if not c['metadata'].requires_deep]

        findings, errors = self._run_over_regions(
            checks, session, regions,
            deep=deep,
            config_manager=config_manager,
            on_check_complete=on_check_complete,
            debug=debug,
            label="engine.run",
            **kwargs,
        )
        result.findings.extend(_without_global_duplicates(findings, regions))
        result.errors.extend(errors)

        if include_loader_errors:
            # named as such: a refused plugin file is not a failed check
            result.errors.extend(f"plugin loader: {e}" for e in self._loader.errors)
        return result

    @staticmethod
    def select_checks(provider: str = "aws", services: Optional[List[str]] = None,
                      exclude_services: Optional[List[str]] = None) -> List[Dict[str, Any]]:
        """Return the registered checks for *provider* after service filters."""
        from .config import normalize_service_name
        checks = registry.get_checks_by_provider(provider)
        if services:
            wanted = {normalize_service_name(s) for s in services}
            checks = [c for c in checks if normalize_service_name(c['metadata'].service) in wanted]
        if exclude_services:
            excluded = {normalize_service_name(s) for s in exclude_services}
            checks = [c for c in checks
                      if normalize_service_name(c['metadata'].service) not in excluded]
        return checks

    @staticmethod
    def select_service_checks(service: Optional[str] = None, check_id: Optional[str] = None,
                              finding_type: Optional[FindingType] = None,
                              deep: bool = False) -> List[Dict[str, Any]]:
        """The checks run_service runs for these filters."""
        if check_id:
            entry = registry.get_check(check_id)
            checks = [entry] if entry else []
        else:
            checks = registry.get_checks_by_service(service) if service else []
            if finding_type is not None:
                checks = [c for c in checks if c['metadata'].finding_type == finding_type]
        if not deep:
            checks = [c for c in checks if not c['metadata'].requires_deep]
        return checks

    def run_service(
        self,
        session: Any,
        regions: List[str],
        service: Optional[str] = None,
        check_id: Optional[str] = None,
        finding_type: Optional[FindingType] = None,
        provider: str = "aws",
        deep: bool = False,
        config_manager: Any = None,
        on_check_complete=None,
        debug: bool = False,
        include_loader_errors: bool = True,
        **kwargs,
    ) -> ScanResult:
        """Run a filtered subset of checks and return a ScanResult.

        This is the single-service entry point used by the per-service CLI
        commands (`kosty ec2 …`, `kosty ai …`, etc.). It reuses the same
        global/regional split and error routing as run(): the check set is
        selected here, then region iteration is delegated to the shared
        _run_over_regions() helper so the split lives in exactly one place.

        Args:
            session: Provider session (e.g., boto3.Session).
            regions: List of regions to scan.
            service: Optional service name filter (e.g., "EC2", "S3"). Ignored
                     when check_id is given.
            check_id: Optional single check to run; takes precedence over
                      service/finding_type selection.
            finding_type: Optional cost/security filter applied to the service
                          check set.
            provider: Provider name (reserved for parity with run()).
            deep: Whether to run checks that require --deep.
            config_manager: Optional config manager for thresholds/exclusions.
            on_check_complete: Optional callback(service: str) after each check.
            debug: Forward per-check timing/errors to stderr.

        Returns:
            ScanResult with the filtered findings and any check errors.
        """
        result = ScanResult()
        checks = self.select_service_checks(service, check_id, finding_type, deep)

        findings, errors = self._run_over_regions(
            checks, session, regions,
            deep=deep,
            config_manager=config_manager,
            on_check_complete=on_check_complete,
            debug=debug,
            label=f"engine.run_service service={service} check_id={check_id}",
            **kwargs,
        )
        result.findings.extend(_without_global_duplicates(findings, regions))
        result.errors.extend(errors)

        if include_loader_errors:
            # named as such: a refused plugin file is not a failed check
            result.errors.extend(f"plugin loader: {e}" for e in self._loader.errors)
        return result

    def _run_over_regions(
        self,
        checks: List[Dict[str, Any]],
        session: Any,
        regions: List[str],
        deep: bool = False,
        config_manager: Any = None,
        on_check_complete=None,
        debug: bool = False,
        label: str = "",
        **kwargs,
    ) -> tuple:
        """Iterate regions applying the global/regional split, once.

        Global checks (region_scope == 'global', e.g. IAM/S3) run only on the
        first region to avoid N duplicate scans; regional checks run per region.
        Shared by run() and run_service() so the split and error routing are
        defined in exactly one place.

        Every check also receives primary_region (the first region) so a
        regional check with an account-wide part, such as the S3 section of
        the public-exposure scan, can run that part once.

        Returns:
            Tuple of (findings, errors).
        """
        global_checks = [c for c in checks if c['metadata'].region_scope == 'global']
        regional_checks = [c for c in checks if c['metadata'].region_scope != 'global']
        if not regions:
            # Every region excluded (e.g. one profile of --profiles): nothing
            # to scan; global checks must not run with region=None.
            return [], []
        first_region = regions[0]

        if debug:
            import sys
            print(
                f"[DEBUG] {label}: {len(checks)} checks total"
                f" ({len(global_checks)} global, {len(regional_checks)} regional)"
                f" regions={regions}",
                file=sys.stderr,
            )

        # One pool for every (check, region) pair instead of one pool per
        # region: a region no longer waits for its slowest check before the
        # next region starts. Global checks (IAM, S3 ... usually the longest)
        # are queued first so they do not end up last on the critical path.
        tasks = [(check, first_region) for check in global_checks]
        tasks += [(check, region) for region in regions for check in regional_checks]
        # the checks start together on botocore's empty model cache: one parse per model
        from kosty.providers.aws.assume import serialize_model_loads
        serialize_model_loads(session)
        findings, errors = self._run_tasks(
            tasks, session,
            deep=deep,
            config_manager=config_manager,
            on_check_complete=on_check_complete,
            debug=debug,
            primary_region=first_region,
            scan_regions=tuple(regions),
            **kwargs
        )
        return findings, errors

    def _run_tasks(self, tasks, session, on_check_complete=None, debug: bool = False, **kwargs) -> tuple:
        """Run (check, region) pairs in one thread pool; return (findings, errors)."""
        import sys
        import time
        from kosty.providers.aws.error_utils import describe_error
        from .exit_codes import is_unreachable_error
        findings = []
        errors = []
        if not tasks:
            return findings, errors
        # Not a `with` block: its exit waits for every queued (check, region)
        # pair, so Ctrl-C would only stop once the whole scan had run.
        executor = ThreadPoolExecutor(max_workers=self._max_workers)
        try:
            futures = {}
            for check, region in tasks:
                future = executor.submit(self._timed_check, check, session, region, **kwargs)
                futures[future] = (check['metadata'], region)

            # A check AWS answered: it found something, or AWS answered one of
            # its calls (record_aws_answer: an empty listing is an answer, one
            # throttled bucket of two is not "nothing answered"). Unknown (no
            # observable client) counts as answered. A check that called no
            # observable client (record_aws_call: a global check outside the
            # primary region) and hit no "AWS could not answer" error answered
            # nothing; it counts only when no check of the scan called one
            # (test doubles).
            answered = False
            silent = called = False
            for future in self._completed(futures):
                metadata, region = futures[future]
                t0 = time.monotonic()
                try:
                    check_findings, contained_errors, elapsed = future.result()
                    findings.extend(check_findings)
                    errors.extend(contained_errors)
                    called = called or getattr(contained_errors, 'aws_called', False)
                    if check_findings or getattr(contained_errors, 'aws_answered', True):
                        answered = True
                    elif not any(is_unreachable_error(m) for m in contained_errors):
                        silent = True   # counts only when no check called AWS (below)
                    if debug:
                        print(
                            f"[DEBUG] {metadata.check_id} [{region}]"
                            f" findings={len(check_findings)} t={elapsed:.2f}s",
                            file=sys.stderr,
                        )
                except Exception as e:
                    elapsed = getattr(e, '_kosty_elapsed', time.monotonic() - t0)
                    errors.append(f"{metadata.check_id} [{region}]: {describe_error(e)}")
                    if debug:
                        print(
                            f"[DEBUG] {metadata.check_id} [{region}]"
                            f" ERROR {describe_error(e)} t={elapsed:.2f}s",   # user info masked (lot 188)
                            file=sys.stderr,
                        )
                finally:
                    if on_check_complete:
                        on_check_complete(metadata.service)
        except BaseException:
            # KeyboardInterrupt / SystemExit: drop the queued checks (running
            # ones finish in the background) and stop now.
            executor.shutdown(wait=False, cancel_futures=True)
            raise
        executor.shutdown(wait=True)
        if not answered and not (silent and not called):
            errors = _as_unreachable_scan(errors)
        return findings, errors

    def _completed(self, futures):
        """Futures as they complete, checking for Ctrl-C every half second.

        as_completed() blocked until the next check finished: after Ctrl-C the
        engine thread (and asyncio.run's executor shutdown) waited for a check
        stuck on an AWS call, up to its read timeout and retries.
        """
        # A queue fed by done callbacks, not concurrent.futures.wait(): a
        # KeyboardInterrupt landing inside wait() while it held every future's
        # lock left them held, and the worker threads blocked forever in
        # set_result (a rare hang after Ctrl-C / docker stop).
        import queue
        finished = queue.Queue()
        for future in futures:
            future.add_done_callback(finished.put)
        remaining = len(futures)
        while remaining:
            if self._cancelled.is_set():
                raise ScanCancelled("scan interrupted")
            try:
                future = finished.get(timeout=0.5)
            except queue.Empty:
                continue
            remaining -= 1
            if self._cancelled.is_set():
                raise ScanCancelled("scan interrupted")
            yield future

    def _timed_check(self, check, session, region, **kwargs):
        """Run _execute_check and return (findings, contained_errors, seconds).

        Timing is measured around the check itself; measuring after
        future.result() (as before) always printed ~0.00s.
        """
        import time
        start = time.monotonic()
        if self._cancelled.is_set():
            raise ScanCancelled("scan interrupted")
        try:
            findings, contained = self._execute_check(check, session, region, **kwargs)
        except SystemExit as exc:
            # a check calling sys.exit() fails alone; it ended the whole scan
            error = RuntimeError(f"the check called sys.exit({exc.code!r})")
            error._kosty_elapsed = time.monotonic() - start
            raise error from None
        except Exception as exc:
            exc._kosty_elapsed = time.monotonic() - start
            raise
        except BaseException as exc:
            # GeneratorExit, asyncio.CancelledError, a KeyboardInterrupt the
            # check raised itself (a real Ctrl-C lands on the main thread,
            # never in a check's thread): that check fails alone, as for
            # sys.exit(), unless the scan really is being interrupted.
            from .interrupts import INTERRUPTED   # (rebound by reset(): read it now)
            if self._cancelled.is_set() or INTERRUPTED:
                raise
            message = f"the check raised {type(exc).__name__}"
            error = RuntimeError(f"{message}: {exc}" if str(exc) else message)
            error._kosty_elapsed = time.monotonic() - start
            raise error from None
        from kosty.providers.aws.arn_utils import derived_arn
        for finding in findings:
            if not getattr(finding, 'arn', '') and hasattr(finding, 'arn'):
                finding.arn = derived_arn(finding)   # exclude.arns matches S3 / EC2 findings too
        return findings, contained, time.monotonic() - start

    def _execute_check(
        self,
        check: Dict[str, Any],
        session: Any,
        region: str,
        **kwargs,
    ) -> List[Finding]:
        """Execute a single check function.

        Exceptions are intentionally re-raised so _run_tasks
        can capture them with timing and route them to ScanResult.errors.

        Returns:
            Tuple of (findings, contained_errors). contained_errors lists the
            errors the check swallowed through handle_check_error.
        """
        func = check['func']
        metadata = check['metadata']
        from kosty.providers.aws.boto_session import wrap_session
        from kosty.providers.aws.error_utils import collect_contained_errors
        session = wrap_session(session, kwargs.get('config_manager'))
        # check_overrides maps check_id -> extra kwargs for that check only, so
        # a service-level flag (`kosty ec2 audit --days 10`) reaches the checks
        # it is meant for instead of every check of the service.
        overrides = kwargs.get('check_overrides') or {}
        call_kwargs = {k: v for k, v in kwargs.items() if k != 'check_overrides'}
        call_kwargs.update(overrides.get(metadata.check_id, {}))
        with collect_contained_errors(metadata.check_id, region) as contained:
            result = func(session=session, region=region, **call_kwargs)
        if isinstance(result, list):
            if metadata.compliance_ids:
                for f in result:
                    if hasattr(f, 'compliance_ids') and not f.compliance_ids:
                        # Copy so each finding owns its dict and lists: the metadata
                        # is shared across the whole scan (and, with --profiles, across
                        # profiles), so a finding must never alias it or its siblings.
                        f.compliance_ids = {fw: list(ctrls)
                                            for fw, ctrls in metadata.compliance_ids.items()}
            return result, contained.messages
        return [], contained.messages

    @property
    def registered_checks(self) -> int:
        """Number of checks currently registered."""
        return registry.count

    @property
    def loader_errors(self) -> List[str]:
        """Any errors encountered during plugin loading."""
        return self._loader.errors

    @property
    def loader_warnings(self) -> List[str]:
        """Any non-fatal warnings from plugin loading (e.g. unlisted files)."""
        return self._loader.warnings
