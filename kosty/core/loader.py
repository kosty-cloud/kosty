"""Plugin Loader — discovers and imports check modules from search paths.

Supports multiple search paths for OSS/Pro gating:
- OSS mode: loads from kosty/providers/aws/services/ only
- Pro mode: adds plugins/pro/ as a second path

Plugin loading failures are isolated. A broken plugin logs a warning
but does not crash the scan. Duplicate check_ids are detected and reported.

In-tree check files are imported under their real package path (e.g.
kosty.providers.aws.services.ebs.check_orphan_volumes) so they share a single
module identity with the native import and register exactly once. Out-of-tree
plugin directories (no __init__.py) keep a synthetic prefix.

Security note — plugin execution model:
    exec_module() runs arbitrary Python code with the same privileges as the
    Kosty process, which typically holds live AWS credentials. This is
    intentional: plugins need boto3 access to call AWS APIs.

    The implication is that the providers/ directory is part of the trust
    boundary. Treat it like any other executable code in your project:
    - Keep it under version control
    - Review changes before merging
    - Ensure the directory is not world-writable on shared systems
      (chmod 755 providers/ is the right posture)

    For the Pro version, plugin integrity is verified against a signed
    manifest before loading. The OSS version relies on standard VCS
    controls and file system permissions.

    The OSS manifest (plugins.sha256) is unsigned and lives in the plugin
    directory itself. It detects stray, edited or corrupted files, but anyone
    who can write to that directory can also rewrite the manifest, so it is
    not a control against such a person; directory permissions are.
"""

import os
import sys
import hashlib
import importlib
import importlib.abc
import importlib.util
import threading
from typing import List, Dict, Optional, Set, Tuple
from dataclasses import dataclass, field

# One plugin load at a time, process-wide. In `--profiles` mode every profile
# thread builds its own EngineScanner; without this lock a second thread saw a
# module already in sys.modules (inserted before exec_module finished) and
# started scanning with a partially populated registry.
_LOAD_LOCK = threading.RLock()


class _RefusedPluginBlocker(importlib.abc.MetaPathFinder):
    """Refuse native imports of plugin files that failed the integrity check.

    Without it, a refused helper (e.g. a tampered sagemaker/_endpoints.py) was
    still executed as soon as a sibling check did
    ``from ...sagemaker._endpoints import ...`` through the normal import
    system, bypassing the manifest entirely.
    """

    def __init__(self):
        # module name -> real paths of the refused files. Keyed by path too so
        # a refusal in one plugin directory never blocks a same-named module
        # elsewhere.
        self.refused: Dict[str, Set[str]] = {}
        # module name -> (real path, manifest SHA-256 or None) of verified files:
        # a native import of one (bedrock -> iam._authz before the loader reaches
        # iam/) runs the verified source, never a __pycache__/*.pyc.
        self.verified: Dict[str, Tuple[str, Optional[str]]] = {}

    def verify(self, module_name: str, filepath: str, digest: Optional[str]) -> None:
        self.verified[module_name] = (os.path.realpath(filepath), digest)

    def refuse(self, module_name: str, filepath: str) -> None:
        self.refused.setdefault(module_name, set()).add(os.path.realpath(filepath))
        if self.verified.get(module_name, ('',))[0] == os.path.realpath(filepath):
            del self.verified[module_name]

    def allow(self, module_name: str, filepath: str) -> None:
        paths = self.refused.get(module_name)
        if paths:
            paths.discard(os.path.realpath(filepath))
            if not paths:
                del self.refused[module_name]

    def find_spec(self, fullname, path=None, target=None):
        paths = self.refused.get(fullname)
        verified = self.verified.get(fullname)
        if not paths and not verified:
            return None
        from importlib.machinery import PathFinder
        spec = PathFinder.find_spec(fullname, path)
        if spec is None or not spec.origin:
            return None
        real = os.path.realpath(spec.origin)
        if paths and real in paths:
            raise ImportError(f"plugin module {fullname} refused by the integrity check")
        if verified and (real == verified[0] or os.path.dirname(real) == os.path.dirname(verified[0])):
            # The verified file, also when the import system preferred another
            # file of the same directory (an extension module _helper.<abi>.so).
            origin = verified[0]
            package = os.path.basename(origin) == '__init__.py'
            return importlib.util.spec_from_file_location(
                fullname, origin, loader=_VerifiedSourceLoader(origin, verified[1]),
                submodule_search_locations=[os.path.dirname(origin)] if package else None)
        return None


class _VerifiedSourceLoader(importlib.abc.Loader):
    """Execute a plugin file's source, re-checked against its manifest hash."""

    def __init__(self, filepath: str, digest: Optional[str]):
        self.filepath = filepath
        self.digest = digest

    def create_module(self, spec):
        return None

    def exec_module(self, module):
        with open(self.filepath, 'rb') as fh:
            source = fh.read()
        if self.digest is not None and hashlib.sha256(source).hexdigest() != self.digest:
            raise ImportError(f"plugin module {module.__name__} changed since its integrity check")
        exec(compile(source, self.filepath, 'exec'), module.__dict__)


_BLOCKER = _RefusedPluginBlocker()


def native_plugins_dir() -> str:
    """kosty/providers/aws/services, where the native checks live (a path inside
    the archive when kosty is imported from a zip)."""
    return os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'providers', 'aws', 'services'))


def _archive_holding(path: str) -> Optional[str]:
    """The file (a zip archive) that *path* lies inside, or None.

    A module imported from a zip has a ``__file__`` such as
    ``/x/kosty.pyz/kosty/core/loader.py``: the first existing ancestor of the
    plugins directory is then a file, not a directory.
    """
    current = os.path.dirname(path)
    while current and not os.path.exists(current):
        parent = os.path.dirname(current)
        if parent == current:
            return None
        current = parent
    return current if current and os.path.isfile(current) else None


def _within(filepath: str, directory: str) -> bool:
    """True when filepath is inside directory (or one of its subdirectories)."""
    directory = os.path.abspath(directory)
    return os.path.commonpath([os.path.abspath(filepath), directory]) == directory
sys.meta_path.insert(0, _BLOCKER)


@dataclass
class LoadResult:
    """Summary of a plugin loading operation."""
    loaded: int = 0
    failed: int = 0
    errors: List[str] = field(default_factory=list)


def _listable(path: str) -> bool:
    """True when the directory *path* can be listed (os.walk can read it)."""
    try:
        with os.scandir(path):
            return True
    except OSError:
        return False


class PluginLoader:
    """Scans directories for Python modules and imports them.

    On import, modules that use @register_check will self-register
    into the global CheckRegistry. The loader doesn't need to know
    what's inside the modules — it just triggers the import.
    """

    def __init__(self):
        self._loaded_paths: List[str] = []
        self._errors: List[str] = []
        self._warnings: List[str] = []
        self._loaded_modules: Dict[str, str] = {}  # module_name -> filepath
        self._loaded_files: set = set()  # realpath(filepath) already executed
        self._manifest: Optional[Dict[str, str]] = None  # rel_path -> sha256
        self._manifest_root: Optional[str] = None  # directory the manifest was loaded from
        self._strict: bool = False

    def load_directory(self, path: str, package_prefix: Optional[str] = None, debug: bool = False, strict: bool = False) -> int:
        """Recursively import all .py files from a directory.

        Args:
            path: Absolute or relative path to scan.
            package_prefix: Fallback module-namespace prefix used ONLY for
                    out-of-tree plugins (a dir without __init__.py, e.g. an
                    external/Pro plugin dir). In-tree check files are imported
                    under their real package path (e.g.
                    kosty.providers.aws.services.ebs.check_orphan_volumes) so a
                    single module identity matches the native import and no
                    duplicate registration occurs. Defaults to "kosty_plugins".
            debug: Print each loaded module and any integrity warnings to stderr.
            strict: When True, refuse plugins that are present on disk but absent
                    from the manifest, and refuse every plugin when the
                    manifest is missing or unreadable (an error is recorded).
                    Default False keeps local contributors unblocked by a
                    stale or missing manifest (warn and allow).

        Returns:
            Number of modules successfully loaded.
        """
        with _LOAD_LOCK:
            return self._load_directory_locked(path, package_prefix, debug, strict)

    def _load_directory_locked(self, path, package_prefix, debug, strict) -> int:
        path = os.path.abspath(path)
        if not os.path.isdir(path):
            archive = _archive_holding(path)
            if archive:
                # kosty imported from a zip (zipimport: a zipapp, a pex, a zip on
                # sys.path): its checks were silently not loaded and the scan of
                # nothing said "No issues found", exit 0. Not supported: the
                # integrity check hashes each plugin file and runs the bytes it
                # hashed, which needs them on disk.
                self._errors.append(
                    f"kosty cannot load its checks from {path}: it is inside the file {archive} (kosty run from a"
                    f" zip archive, zipapp or pex); checks are loaded and integrity-checked only from a directory:"
                    f" install kosty as a directory (pip install kosty)")
            else:
                self._errors.append(f"Directory not found: {path}")
            return 0

        if path in self._loaded_paths:
            return 0

        self._strict = strict
        self._plugins_root = path   # names in messages, with or without a manifest
        self._manifest = self._load_manifest(path)
        self._manifest_root = path if self._manifest is not None else None   # per directory
        if self._manifest is not None:
            pass
        elif strict:
            # Strict mode is fail-closed: without a readable manifest nothing
            # can be verified, so nothing is loaded.
            self._errors.append(
                f"Refused all plugins in {path}: no readable plugins.sha256 (strict mode) — "
                f"run scripts/generate_manifest.py"
            )
            self._loaded_paths.append(path)
            return 0
        elif _listable(path):
            self._warnings.append(
                f"no plugins.sha256 in {path} — plugin integrity not verified"
            )
        # (an unlistable directory, chmod 000: its plugins.sha256 cannot be seen, not missing;
        # "Unreadable plugin directory" below names it, the warning before it was false)
        if debug:
            if self._manifest is not None:
                print(f"[DEBUG] loader: manifest loaded ({len(self._manifest)} entries) from {path}", file=sys.stderr)
            else:
                print(f"[DEBUG] loader: no manifest found in {path}", file=sys.stderr)

        # Pass 1: verify every file before executing any of them, so a refused
        # helper module can be blocked before a sibling imports it natively.
        # Directories are walked in sorted order so which file wins a
        # duplicate check_id does not depend on the filesystem.
        # Package __init__.py files are verified too: Python runs them as soon
        # as a plugin imports a sibling module, so a modified one must refuse
        # its whole package (and is blocked from native imports).
        candidates = []
        refused_dirs = []
        walked = set()   # manifest-style paths of the .py files seen (symlinked dirs are not walked)
        unlisted = []    # directories os.walk could not list (chmod 000): their files are not seen
        for root, dirs, files in os.walk(path, onerror=unlisted.append):
            dirs[:] = sorted(d for d in dirs if d != '__pycache__')
            for filename in sorted(files):
                if filename.endswith('.py'):
                    walked.add(os.path.relpath(os.path.join(root, filename), path).replace(os.sep, '/'))
                if not filename.endswith('.py'):
                    continue
                filepath = os.path.join(root, filename)
                if filename.startswith('__'):
                    if filename != '__init__.py':
                        self._verify_plugin(filepath)
                        continue
                    package = self._derive_module_name(filepath, path, package_prefix).rsplit('.', 1)[0]
                    if self._verify_plugin(filepath):
                        if not any(_within(filepath, d) for d in refused_dirs):
                            _BLOCKER.allow(package, filepath)  # e.g. fixed since a previous load
                            _BLOCKER.verify(package, filepath, self._expected_digest(filepath))
                    else:
                        refused_dirs.append(root)
                        _BLOCKER.refuse(package, filepath)
                    continue
                module_name = self._derive_module_name(filepath, path, package_prefix)
                if any(_within(filepath, d) for d in refused_dirs):
                    self._refuse(module_name, filepath)
                elif self._verify_plugin(filepath):
                    _BLOCKER.allow(module_name, filepath)  # e.g. fixed since a previous load
                    _BLOCKER.verify(module_name, filepath, self._expected_digest(filepath))
                    candidates.append((filepath, module_name))
                else:
                    self._refuse(module_name, filepath)

        # A directory that cannot be listed: os.walk skipped it without a word, its files were
        # said "Missing plugin ... (deleted, or in a symlinked directory)" (nothing at all
        # without a manifest), the wrong cause. Named as it is, exit 1 as before.
        unreadable = []
        for error in unlisted:
            directory = getattr(error, 'filename', None) or path
            unreadable.append(directory)
            name = self._display_path(directory) if directory != path else path
            self._errors.append(
                f"Unreadable plugin directory: {name} ({error.strerror or type(error).__name__}): its checks"
                f" are not loaded; fix its permissions or reinstall kosty")

        # A file listed in the manifest but gone from disk: its checks are
        # missing (the scan said "No issues found"): a loader error
        if self._manifest is not None:
            for rel_path in sorted(self._manifest):
                if any(_within(os.path.join(path, rel_path), d) for d in unreadable):
                    continue   # named by its unreadable directory
                if rel_path.endswith('.py') and rel_path not in walked:
                    self._errors.append(
                        f"Missing plugin: {rel_path} is listed in plugins.sha256 but was not found (deleted, or in a"
                        f" symlinked directory): restore it (reinstall kosty), or if it was removed on purpose run"
                        f" scripts/generate_manifest.py")

        # Pass 2: import the verified files.
        loaded = 0
        for filepath, module_name in candidates:
            if self._import_module(filepath, module_name, debug=debug):
                loaded += 1
                if debug:
                    print(f"[DEBUG] loader: loaded {os.path.relpath(filepath, path)}", file=sys.stderr)

        self._loaded_paths.append(path)

        if debug:
            print(
                f"[DEBUG] loader: {loaded} modules loaded, "
                f"{len(self._errors)} errors, {len(self._warnings)} warnings",
                file=sys.stderr,
            )

        return loaded


    def _derive_module_name(self, filepath: str, path: str, package_prefix: Optional[str]) -> str:
        """Compute the module name under which to import a check file.

        In-tree files (those whose directory chain is a real Python package,
        marked by __init__.py at every level) get their native importable name,
        e.g. kosty.providers.aws.services.ebs.check_orphan_volumes. That is the
        same name the test suite uses for a direct import, so the
        `if module_name in sys.modules` guard absorbs the duplicate and the
        decorator runs once.

        Out-of-tree files (a dir without __init__.py — an external/Pro plugin
        directory) keep a synthetic prefix derived from package_prefix, so those
        plugins are unaffected.
        """
        module_stem = os.path.basename(filepath)[:-3]  # strip ".py"
        parts = [module_stem]
        current = os.path.dirname(os.path.abspath(filepath))

        # Walk up while each directory is a package (has __init__.py), building
        # the dotted chain from the top-most package down to the file.
        while os.path.isfile(os.path.join(current, '__init__.py')):
            parts.insert(0, os.path.basename(current))
            parent = os.path.dirname(current)
            if parent == current:
                break
            current = parent

        if len(parts) > 1:
            # At least one ancestor is a package: this is an in-tree file, so
            # its native import path is the right single identity.
            return '.'.join(parts)

        # No package ancestor: out-of-tree plugin, keep a synthetic prefix.
        rel_path = os.path.relpath(filepath, path)
        prefix = package_prefix or "kosty_plugins"
        return f"{prefix}.{rel_path[:-3].replace(os.sep, '.')}"


    def _display_path(self, filepath: str) -> str:
        """The plugin file as the manifest names it (ec2/__init__.py, not __init__.py)."""
        root = getattr(self, '_manifest_root', None) or getattr(self, '_plugins_root', None)
        if root:
            try:
                return os.path.relpath(filepath, root).replace(os.sep, '/')
            except ValueError:
                pass
        return os.path.basename(filepath)

    def _load_manifest(self, plugins_dir: str) -> Optional[Dict[str, str]]:
        """Load plugins.sha256 from the plugins directory if it exists.

        Returns a dict mapping relative path -> expected hex digest,
        or None if no manifest is present (verification is skipped).
        """
        manifest_path = os.path.join(plugins_dir, 'plugins.sha256')
        if not os.path.exists(manifest_path):
            return None

        manifest = {}
        try:
            with open(manifest_path) as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    # Tolerant parsing: sha256sum emits "<digest>  <path>" (two
                    # spaces) in text mode and "<digest> *<path>" in binary mode,
                    # and some tools use a tab. Split on the first run of
                    # whitespace and drop a leading '*' binary-mode marker.
                    parts = line.split(None, 1)
                    if len(parts) == 2:
                        digest, rel_path = parts
                        rel_path = rel_path.lstrip('*')
                        manifest[rel_path] = digest
        except Exception as e:
            self._errors.append(f"Failed to read manifest: {e}")
            return None

        return manifest

    def _verify_plugin(self, filepath: str) -> bool:
        """Check the plugin's SHA-256 against the manifest.

        Returns True if the plugin passes (or if no manifest is loaded).
        Surfaces a warning for plugins not listed in the manifest, and an
        error for hash mismatches — those are refused outright. In strict
        mode an unlisted plugin is refused as well.

        The relative path is computed against the directory the manifest was
        loaded from (self._manifest_root), so manifest lookups do not depend on
        where in the tree an individual file lives.
        """
        if self._manifest is None or self._manifest_root is None:
            return True

        # The manifest uses '/' (scripts/generate_manifest.py) on every OS.
        rel_path = os.path.relpath(filepath, self._manifest_root).replace(os.sep, '/')
        expected = self._manifest.get(rel_path)

        if expected is None:
            # Plugin exists on disk but isn't in the manifest.
            name = self._display_path(filepath)
            if self._strict:
                self._errors.append(
                    f"Refused {name}: not in manifest (strict mode) — "
                    f"run scripts/generate_manifest.py"
                )
                return False
            # Default: warn but allow — contributors adding new checks locally
            # shouldn't be blocked by a stale manifest. Surface it as a warning
            # so the engine/CLI can show it, not just under --debug.
            self._warnings.append(
                f"{name} not in manifest — run scripts/generate_manifest.py before release"
            )
            return True

        h = hashlib.sha256()
        try:
            with open(filepath, 'rb') as f:
                for chunk in iter(lambda: f.read(65536), b''):
                    h.update(chunk)
        except OSError as e:
            # A plugin that cannot be read (chmod 000, an I/O error) cannot be
            # verified: refused like a tampered one (it raised a traceback that
            # stopped every command, the scan included).
            self._errors.append(
                f"Unreadable plugin: {self._display_path(filepath)} ({e.strerror or type(e).__name__}): its checks"
                f" are not loaded; fix its permissions or reinstall kosty")
            return False
        actual = h.hexdigest()

        if actual != expected:
            self._errors.append(
                f"Integrity check failed: {self._display_path(filepath)} "
                f"(expected {expected[:12]}..., got {actual[:12]}...)"
            )
            return False

        return True

    def _refuse(self, module_name: str, filepath: str) -> None:
        """Block this file's module for the rest of the process and drop what it registered."""
        _BLOCKER.refuse(module_name, filepath)
        if module_name in sys.modules:
            # Imported before this load (e.g. a native import): its checks are
            # already registered, so remove them along with the module.
            from .registry import registry
            for check_id, entry in list(registry._checks.items()):
                if getattr(entry['func'], '__module__', None) == module_name:
                    del registry._checks[check_id]
            del sys.modules[module_name]

    def _expected_digest(self, filepath: str) -> Optional[str]:
        """The manifest's SHA-256 for *filepath* (None without a manifest or entry)."""
        if self._manifest is None or self._manifest_root is None:
            return None
        return self._manifest.get(os.path.relpath(filepath, self._manifest_root).replace(os.sep, '/'))

    def _bytes_match_manifest(self, filepath: str, source: bytes) -> bool:
        """True when *source* is what the manifest lists (or no manifest / entry applies)."""
        if self._manifest is None or self._manifest_root is None:
            return True
        rel_path = os.path.relpath(filepath, self._manifest_root).replace(os.sep, '/')
        expected = self._manifest.get(rel_path)
        return expected is None or hashlib.sha256(source).hexdigest() == expected

    def _import_module(self, filepath: str, module_name: str, debug: bool = False) -> bool:
        """Import a single module by file path with isolation.

        Args:
            filepath: Absolute path to the .py file.
            module_name: Fully qualified module name.
            debug: Print integrity check results to stderr.

        Returns:
            True if import succeeded, False otherwise.
        """
        real = os.path.realpath(filepath)

        # Skip re-executing a module that is already imported under this exact
        # name (e.g. a native `import kosty.providers.aws.services...` ran
        # earlier, or a prior load_directory call in the same process). Its
        # @register_check already ran against the live registry, so re-running
        # the file would only risk a spurious duplicate warning. Count it as
        # loaded so loaded_count reflects a module whose checks are present as a
        # result of this call, not just freshly exec'd files.
        if module_name in sys.modules:
            self._loaded_modules.setdefault(module_name, filepath)
            self._loaded_files.add(real)
            return True

        # Defensive net: if this exact source file was already executed under
        # any module name, do not run it again. This neutralizes the
        # same-file-under-two-names case regardless of naming, while leaving a
        # genuine cross-file conflict intact — two DIFFERENT files declaring the
        # same check_id have different realpaths, so both still execute and the
        # registry's duplicate-check_id warning still fires.
        if real in self._loaded_files:
            self._loaded_modules.setdefault(module_name, filepath)
            return True

        # Skip if file is empty or too small to contain a check
        try:
            size = os.path.getsize(filepath)
            if size < 50:
                return False
        except OSError:
            return False

        # Integrity was verified in load_directory's first pass, before any
        # plugin code ran.

        try:
            spec = importlib.util.spec_from_file_location(module_name, filepath)
            if spec is None or spec.loader is None:
                self._errors.append(f"Cannot create spec for {filepath}")
                return False

            module = importlib.util.module_from_spec(spec)
            sys.modules[module_name] = module

            try:
                # The bytes that were verified, re-checked and compiled here: the
                # import system would run a matching __pycache__/*.pyc instead
                # (and the file could change between the check and the import).
                with open(filepath, 'rb') as fh:
                    source = fh.read()
                if not self._bytes_match_manifest(filepath, source):
                    del sys.modules[module_name]
                    self._errors.append(f"Integrity check failed: {self._display_path(filepath)} changed before import")
                    return False
                from .registry import registry as _registry
                warnings_before = len(_registry._warnings)   # its duplicate warnings dropped on failure
                exec(compile(source, filepath, 'exec'), module.__dict__)
            except (Exception, SystemExit) as e:   # sys.exit() / argparse at import too
                # Rollback: remove from sys.modules on failure, and the checks it
                # registered before failing (they ran although the plugin failed);
                # a check it overrode is put back, with no duplicate warning.
                # Checks of modules it imported (loaded on their own) stay.
                del sys.modules[module_name]
                if 'warnings_before' in locals():
                    for check_id, entry in list(_registry._checks.items()):
                        # the entry before the failing module's own registrations
                        # (one that a module it imported registered included)
                        while entry is not None and entry.get('registered_by') == module_name:
                            entry = entry.get('replaced')
                        if entry is None:
                            del _registry._checks[check_id]
                        elif entry is not _registry._checks[check_id]:
                            _registry._checks[check_id] = entry
                    _registry._warnings[warnings_before:] = [
                        w for w in _registry._warnings[warnings_before:] if f": {module_name} overrides " not in w]
                self._errors.append(f"Failed to exec {self._display_path(filepath)}: {type(e).__name__}: {e}")
                return False

            self._loaded_modules[module_name] = filepath
            self._loaded_files.add(real)
            return True

        except Exception as e:
            self._errors.append(f"Failed to load {self._display_path(filepath)}: {type(e).__name__}: {e}")
            return False

    def get_load_summary(self) -> LoadResult:
        """Return structured summary of loading operations."""
        return LoadResult(
            loaded=len(self._loaded_modules),
            failed=len(self._errors),
            errors=list(self._errors),
        )

    @property
    def errors(self) -> List[str]:
        """Plugin loading errors (non-fatal)."""
        return self._errors

    @property
    def warnings(self) -> List[str]:
        """Non-fatal plugin warnings (e.g. a file missing from the manifest)."""
        return self._warnings

    @property
    def loaded_paths(self) -> List[str]:
        """Directories that have been scanned."""
        return self._loaded_paths

    @property
    def loaded_count(self) -> int:
        """Number of modules successfully loaded."""
        return len(self._loaded_modules)

    def require_checks(self, path: str, provider: str = 'aws') -> None:
        """Record an error when no *provider* check is registered after loading *path*.

        A scan that loaded no check ran nothing: it must not say "No issues
        found" and exit 0 (an empty plugins directory, every file gone without
        a manifest). Not repeated when the loader already said why.
        """
        from .registry import registry
        if not registry.get_checks_by_provider(provider) and not self._errors:
            self._errors.append(
                f"No check loaded from {os.path.abspath(path)}: kosty cannot scan anything; reinstall kosty")
