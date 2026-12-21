"""Report persistence layer — local filesystem and S3.

StorageManager handles the actual I/O after the reporter has serialized
findings to a string. Keeping this separate from the reporter means the
reporter doesn't need to know anything about S3 paths or network shares.

S3 uploads use AES256 server-side encryption by default. The validation
step (validate_save_location) runs before the scan starts so we fail fast
rather than completing a 10-minute scan only to discover we can't write
the output.

Network share support (UNC paths, /mnt/, /Volumes/) uses asyncio timeouts
to avoid hanging indefinitely on unreachable mounts.
"""

import errno
import os
import stat
import asyncio
import threading
import sys
import boto3
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

from .exceptions import SaveLocationError
from .output_formats import REPORT_FILE_EXTENSIONS, report_content_type, report_extension



def expand_home(path) -> str:
    """'~' and '~/...' are the home directory; '~backup/...' stays a folder
    name (Path.expanduser would look up a user called backup)."""
    text = str(path)
    if text == '~' or text.startswith(('~/', '~' + os.sep)):
        return os.path.expanduser(text)
    return text

def _resolve(path: Path) -> Path:
    """path.resolve(), a symbolic link loop an OSError (ELOOP) on every Python: 3.10 to 3.12
    raise RuntimeError("Symlink loop from ...") there, which no caller expecting an OSError
    caught (`ln -s output output; kosty audit --profiles --output json`: a traceback).

    Python 3.13 returns the path unresolved instead: the loop is found by a stat of the
    result, which ELOOP fails. A loop at ./output or a --save-to directory then said
    "[Errno 17] File exists" (the mkdir after) on 3.13, "Too many levels of symbolic links"
    on 3.10: the latter now on both. Any other stat failure (absent, no permission) is left
    to the calls that follow, as before."""
    def loop():
        # named absolute, as the RuntimeError and the errors of the later calls name it
        return OSError(errno.ELOOP, os.strerror(errno.ELOOP), str(path.absolute()))
    try:
        resolved = path.resolve()
    except RuntimeError:
        raise loop() from None
    try:
        os.stat(resolved)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise loop() from None
    return resolved


def confine_local_path(file_path: str, allow_outside_cwd: bool = False) -> Path:
    """Resolve a local --save-to path and confine it to the current directory.

    resolve() only normalizes the path (collapsing '..' and symlinks); it does
    not by itself prevent writing outside an intended root. Confinement is
    enforced here: unless allow_outside_cwd is set, a destination that resolves
    outside the current working directory raises SaveLocationError. s3:// paths
    are handled elsewhere and never reach this function.
    """
    resolved = _resolve(Path(expand_home(file_path)))   # save_to: ~/reports, not ./~/reports
    if not allow_outside_cwd:
        _refuse_outside_cwd(resolved)
    return resolved


def _refuse_outside_cwd(resolved: Path) -> None:
    """SaveLocationError unless the resolved path *resolved* is in the current directory."""
    cwd = Path.cwd().resolve()
    if resolved != cwd and cwd not in resolved.parents:
        raise SaveLocationError(
            f"Refusing to write outside the current directory: {resolved}. "
            f"Pass --allow-outside-cwd (or set save_to_allow_outside: true) to override."
        )


def open_report_file(file_path: str, allow_outside_cwd: bool = False, exclusive: bool = False):
    """The report file *file_path* opened for writing ('wb': created or emptied; with
    *exclusive*, created only: FileExistsError when something is at the name).

    Every file kosty writes goes through here: the report, the CSV next to an
    explicit report name (out/report.csv for --save-to out/report.json), each
    .sha256 sidecar, the --profiles reports and summary. Only the --save-to
    value used to be resolved and confined: a symbolic link planted at
    out/report.csv or out/report.json.sha256 was followed by open(), and a file
    outside the current directory was overwritten. Here the directory of each
    file is resolved and confined (unless allow_outside_cwd), and the file is
    opened without following a symbolic link at its last component
    (O_NOFOLLOW; an lstat check where the platform has no O_NOFOLLOW, Windows).
    A link at such a name is refused even with --allow-outside-cwd: a link
    planted in a shared directory is not where the user asked the report to go.

    The file is opened without O_TRUNC and with O_NONBLOCK, then checked: an
    existing file must be a regular file (a FIFO planted there blocked the write
    forever) with no other hard link (one to a file outside was emptied and
    rewritten); only then is it emptied. Where the platform allows (POSIX), the
    directory is opened from the current directory one component at a time, no
    symbolic link followed (_open_directory), and the file is created relative to
    it (dir_fd): a directory swapped for a link after the check is not followed.
    """
    directory, name, local_dir = _as_opened(file_path)
    target = directory / name
    if not allow_outside_cwd:
        _refuse_outside_cwd(target)
    local = os.path.join(local_dir, name)
    nofollow = getattr(os, 'O_NOFOLLOW', 0)
    if not nofollow and os.path.islink(local):
        raise _symlink_refused(target)
    dir_fd = None

    def opener(path, flags):
        flags = (flags & ~os.O_TRUNC) | nofollow | _NONBLOCK | (os.O_EXCL if exclusive else 0)
        fd = (os.open(name, flags, 0o666, dir_fd=dir_fd) if dir_fd is not None
              else os.open(path, flags, 0o666))
        try:
            _regular_file_emptied(fd, target)
        except BaseException:
            os.close(fd)
            raise
        return fd
    try:
        dir_fd = _open_directory(directory, nofollow, local_dir)
        return open(local, 'wb', opener=opener)
    except OSError as exc:
        if os.path.islink(local):   # O_NOFOLLOW: ELOOP (EMLINK on FreeBSD)
            raise _symlink_refused(target) from None
        try:
            fifo = stat.S_ISFIFO(os.lstat(local).st_mode)
        except OSError:
            fifo = False
        if fifo:   # O_NONBLOCK on a FIFO without a reader: ENXIO
            raise _not_regular(target) from None
        if exc.filename is not None:
            # the path written, as open(file_path) said: not the name given to the dir_fd
            # open ("Permission denied: 'r.json'") nor the path from the current directory
            exc.filename = file_path
        raise
    finally:
        if dir_fd is not None:
            os.close(dir_fd)


_NONBLOCK = getattr(os, 'O_NONBLOCK', 0)

# Names tried for a default report name (the name, then _2 ... _N) before giving up.
_NEW_NAME_TRIES = 1000


def open_new_report_file(file_path: str, allow_outside_cwd: bool = False, first: int = 1):
    """(name, file) of a new report file for the default name *file_path*, opened as
    open_report_file opens it but created exclusively (O_EXCL).

    Default names only have a one-second timestamp: two runs saving in the same second
    (two profiles, a cron job and a manual run) wrote the same name, and the second
    silently replaced the first report and its .sha256. A name already taken by a regular
    file (another run's report) is left alone and the next free one is used: name_2.json,
    name_3.json ... Anything else at the name (a symbolic link, a FIFO, a directory) is no
    report of another run: the error open_report_file always gave is raised (for a directory,
    without any open: never the truncating open on a default name). An explicit --save-to
    file name does not come here: it is rewritten, as documented.

    *first* is the suffix tried first (report_suffix of the run's first file): the CSV and
    the other files of a run take the JSON's suffix when it is free for them, so the files
    of one run share one name; when it is not, the next free one is used.
    """
    stem, ext = os.path.splitext(file_path)
    first = first if 1 <= first <= _NEW_NAME_TRIES else 1
    numbers = [first] + [n for n in range(1, _NEW_NAME_TRIES + 1) if n != first]
    for number in numbers:
        name = file_path if number == 1 else f'{stem}_{number}{ext}'
        for _attempt in range(3):
            try:
                return name, open_report_file(name, allow_outside_cwd, exclusive=True)
            except FileExistsError:
                kind = _kind_at(name)
                if kind == 'missing':
                    continue   # removed since: try the exclusive open again, never one that empties
                if kind == 'directory':
                    # the error open() always gave for it, raised without opening anything: a
                    # report swapped in since would be emptied by the truncating open
                    raise IsADirectoryError(errno.EISDIR, os.strerror(errno.EISDIR), name) from None
                if kind == 'other':
                    # (a link or a FIFO is refused by open_report_file itself; this is anything
                    # else that is not a regular file, a socket: still an exclusive open)
                    return name, open_report_file(name, allow_outside_cwd, exclusive=True)
                break          # another run's report (or unknown): the next name
    raise SaveLocationError(
        f"Refusing to overwrite a report: {file_path}, {stem}_2{ext} ... {stem}_{_NEW_NAME_TRIES}{ext}"
        f" are all taken. Move some away, or save the report elsewhere.")


def report_suffix(requested: str, written: str) -> int:
    """The suffix number open_new_report_file gave *written* for the default name *requested*
    (1: the name itself; 2 for name_2.json ...)."""
    stem = os.path.splitext(os.path.basename(requested))[0]
    got = os.path.splitext(os.path.basename(written))[0]
    if got.startswith(stem + '_') and got[len(stem) + 1:].isdigit():
        return int(got[len(stem) + 1:])
    return 1


def _kind_at(file_path: str) -> str:
    """What is at *file_path* (lstat by its path from the current directory, the name itself
    not followed): 'missing', 'directory', 'other' (a link, a FIFO, a socket: no report), or
    'taken' (a regular file, or what lstat cannot tell: never opened in a way that empties it)."""
    try:
        _directory, name, local_dir = _as_opened(file_path)
        info = os.lstat(os.path.join(local_dir, name))
    except FileNotFoundError:
        return 'missing'
    except OSError:
        return 'taken'
    if stat.S_ISDIR(info.st_mode):
        return 'directory'
    return 'taken' if stat.S_ISREG(info.st_mode) else 'other'


def _as_opened(file_path: str):
    """(resolved directory, name, the directory's path as opened) of *file_path*.

    The directory is opened by its path from the current directory, never by an absolute
    path that can be longer than PATH_MAX (a deep current directory: the default report was
    not saved, lot 172). A relative directory name is opened as given (`..` walked as the
    system does), one component at a time with no symbolic link followed: in a current directory longer than
    PATH_MAX, resolve() cannot see a link (ENAMETOOLONG on its lstat, taken for no link on
    Python 3.13), and `a -> ../outside` led out of the confinement. An absolute one (the
    --save-to value and the --profiles directory, resolved by the caller) is opened resolved,
    relative to the current directory when inside it.
    """
    dirname = os.path.dirname(file_path)
    directory = _resolve(Path(dirname or '.'))
    if dirname and not os.path.isabs(dirname):
        return directory, os.path.basename(file_path), dirname
    return directory, os.path.basename(file_path), _from_cwd(directory)


def _from_cwd(path: Path) -> str:
    """The resolved *path* as written to: relative to the current directory when inside it
    ('.' for the current directory itself), absolute otherwise (--allow-outside-cwd)."""
    try:
        cwd = Path.cwd().resolve()
    except OSError:   # the current directory removed
        return str(path)
    if path == cwd:
        return '.'
    if cwd in path.parents:
        return str(path.relative_to(cwd))
    return str(path)


def _open_directory(directory: Path, nofollow: int, local: str = None):
    """A descriptor on *directory* (resolved, confined) for os.open(dir_fd=), or None where the
    platform has none (Windows) or a directory on the way cannot be opened for reading (search
    permission only): the file is opened by its path then, its components checked here.

    *local* is the path opened (_as_opened; the resolved path from the current directory when
    not given). It is walked from the current directory (or the root) one component at a time:
    each one lstat'ed, a symbolic link refused, and opened with O_NOFOLLOW relative to the one
    before. No link is followed on the way, whether Python could resolve it or not.
    """
    if os.open not in os.supports_dir_fd or not hasattr(os, 'O_DIRECTORY'):
        return None
    local = _from_cwd(directory) if local is None else local
    fd = _walk_directory(local, directory, nofollow)
    if fd is None:
        return None
    try:
        # the path still leads to that directory: nothing swapped since the walk
        if not os.path.samestat(os.fstat(fd), os.stat(local)):
            raise _changed(directory)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _walk_directory(local: str, directory: Path, nofollow: int):
    """The descriptor of *local* opened component by component (see _open_directory), or None
    once a component cannot be opened for reading (the rest still lstat'ed)."""
    parts = Path(local).parts
    if os.path.isabs(local):
        start, parts, shown = parts[0], parts[1:], Path(parts[0])
    else:
        start, shown = '.', Path(os.getcwd())
    pending = []   # components below the last directory opened, checked by lstat only
    try:
        fd = os.open(start, os.O_RDONLY | os.O_DIRECTORY)
    except PermissionError:
        fd, pending = None, [start]
    try:
        for index, part in enumerate(parts):
            here = os.path.join(*pending, part)
            info = os.stat(here, dir_fd=fd, follow_symlinks=False)
            if stat.S_ISLNK(info.st_mode):
                raise _symlink_refused(shown.joinpath(*parts[:index + 1]))
            if not stat.S_ISDIR(info.st_mode):
                raise _changed(directory)
            if fd is None or pending:
                pending.append(part)
                continue
            try:
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | nofollow, dir_fd=fd)
            except PermissionError:
                pending.append(part)
                continue
            except OSError as exc:
                # swapped for a link or a file since its lstat (O_NOFOLLOW: ENOTDIR on
                # macOS, ELOOP on Linux, EMLINK on FreeBSD)
                if exc.errno in (errno.ENOTDIR, errno.ELOOP, errno.EMLINK):
                    raise _changed(directory) from None
                raise
            os.close(fd)
            fd = child
    except BaseException:
        if fd is not None:
            os.close(fd)
        raise
    if pending:
        if fd is not None:
            os.close(fd)
        return None
    return fd


def _changed(directory: Path) -> SaveLocationError:
    return SaveLocationError(f"Refusing to write to {directory}: it changed while being written")


def report_name_taken(file_path: str) -> bool:
    """True when something (a file, a link, a directory) is at *file_path*: an lstat by its path
    from the current directory, the name itself not followed. Nothing is ever removed."""
    try:   # the resolve() in _as_opened too: a removed current directory is "nothing known"
        _directory, name, local_dir = _as_opened(file_path)
        os.lstat(os.path.join(local_dir, name))
    except OSError:   # ENOENT, ENOTDIR, ENAMETOOLONG ...: nothing known there
        return False
    return True


def read_report_file(file_path: str, allow_outside_cwd: bool = False, limit: int = 65536):
    """The bytes of the regular file of one link at *file_path*, opened for reading the way
    open_report_file opens it for writing (directory confined and walked with no link
    followed, the name with O_NOFOLLOW and O_NONBLOCK), or None: nothing there, a symbolic
    link, a directory, a FIFO, a hard link of another file, unreadable, or more than *limit*
    bytes. Nothing is created, emptied or removed. For the note of a .sha256 kosty could not
    rewrite: whether the one left there still matches the report."""
    nofollow = getattr(os, 'O_NOFOLLOW', 0)
    try:
        directory, name, local_dir = _as_opened(file_path)
        if not allow_outside_cwd:
            _refuse_outside_cwd(directory / name)
        local = os.path.join(local_dir, name)
        if not nofollow and os.path.islink(local):
            return None
        dir_fd = _open_directory(directory, nofollow, local_dir)
        try:
            flags = os.O_RDONLY | nofollow | _NONBLOCK | getattr(os, 'O_BINARY', 0)
            fd = (os.open(name, flags, dir_fd=dir_fd) if dir_fd is not None else os.open(local, flags))
        finally:
            if dir_fd is not None:
                os.close(dir_fd)
    except (OSError, ValueError, SaveLocationError):
        return None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            return None
        data = b''
        while len(data) <= limit:
            chunk = os.read(fd, limit + 1 - len(data))
            if not chunk:
                return data
            data += chunk
        return None   # more than the limit: not read further
    except OSError:
        return None
    finally:
        os.close(fd)


def refuse_unwritable_name(target: Path) -> None:
    """SaveLocationError for what open_report_file would refuse at *target* (a resolved
    path), from lstat alone: a FIFO is not opened (it would block), nothing is created.
    For the pre-scan validation of the names an explicit --save-to writes."""
    try:
        info = os.lstat(target)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(info.st_mode):
        raise _symlink_refused(target)
    if not stat.S_ISREG(info.st_mode):
        raise _not_regular(target)
    if info.st_nlink > 1:
        raise _hard_links(target)


def _regular_file_emptied(fd: int, target: Path) -> None:
    """Refuse what is not a regular file of one link, then leave blocking mode and empty it."""
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode):
        raise _not_regular(target)
    if info.st_nlink > 1:
        raise _hard_links(target)
    if _NONBLOCK:
        import fcntl
        fcntl.fcntl(fd, fcntl.F_SETFL, fcntl.fcntl(fd, fcntl.F_GETFL) & ~_NONBLOCK)
    os.ftruncate(fd, 0)


def _hard_links(target: Path) -> SaveLocationError:
    return SaveLocationError(
        f"Refusing to write to {target}: it has other hard links (the same file under another "
        f"name). Remove it, or save the report elsewhere.")


def _not_regular(target: Path) -> SaveLocationError:
    return SaveLocationError(
        f"Refusing to write to {target}: not a regular file. Remove it, or save the report elsewhere.")


def _symlink_refused(target: Path) -> SaveLocationError:
    return SaveLocationError(
        f"Refusing to write through a symbolic link: {target}. Remove it, or save the report elsewhere.")


# Extensions that make the last path part a file name (others are directories).
# Derived from the output-format registry so a new format cannot move json/csv.
_REPORT_SUFFIXES = tuple(REPORT_FILE_EXTENSIONS.values())


def _is_directory_target(path, file_path: str) -> bool:
    """True when a local --save-to value names a directory, not a report file.

    A path is a file name only with a report extension: reports/2026.11 (a
    directory not created yet) is a directory, not "2026" + ".11".
    """
    return (path.is_dir() or file_path.endswith('/') or file_path.endswith('\\')
            or path.suffix.lower() not in _REPORT_SUFFIXES)


def _formats_written(output: str = None) -> tuple:
    """The report formats `--output` writes to a file.

    A single file format (json, csv, junit, …) writes just itself; `all` writes
    exactly the core pair json+csv (never an additive format), and so do console /
    None / an unknown value (defensive)."""
    return (output,) if output in REPORT_FILE_EXTENSIONS else ('json', 'csv')


def _s3_directory(key_prefix: str) -> str:
    """The "directory" part of an s3:// key prefix (an object name is dropped)."""
    prefix = key_prefix.rstrip('/')
    last = prefix.rsplit('/', 1)[-1]
    if prefix and not key_prefix.endswith('/') and last.lower().endswith(_REPORT_SUFFIXES):
        return prefix.rsplit('/', 1)[0] if '/' in prefix else ''
    return prefix



async def _in_thread(call):
    """Run a blocking S3 call off the event loop, without waiting for it on Ctrl-C.

    `with ThreadPoolExecutor()` joined the call on cancel: Ctrl-C waited for an
    S3 endpoint that does not answer (read timeout x retries).
    """
    loop = asyncio.get_running_loop()
    executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix='kosty-s3')
    try:
        return await loop.run_in_executor(executor, call)
    finally:
        executor.shutdown(wait=False)

class StorageManager:
    """Writes report files to local disk, network shares, or S3.

    All public methods are async because S3 operations are I/O-bound and
    we want to keep the CLI responsive during large org-wide scans.
    """

    def __init__(self, session=None):
        # The scan's boto3 session (role_arn / aws_profile): reports go to the
        # account being audited, not to whatever the ambient credentials are.
        self.session = session
        self.s3_client = None

    def _get_s3_client(self):
        """Return the S3 client, creating it on first use.

        Validation and save usually run on different StorageManager instances
        (the CLI validates on one, the reporter saves through another), so the
        save path cannot rely on validation having created the client. Both
        paths build it the same way here.
        """
        if self.s3_client is None:
            self.s3_client = (self.session or boto3).client('s3')
            # a proxy's 200 page to the upload is no "saved" (a DLP proxy blocking uploads)
            from kosty.providers.aws.error_utils import refuse_html_pages
            refuse_html_pages(self.s3_client)
        return self.s3_client

    async def validate_save_location(self, save_to: str, allow_outside_cwd: bool = False,
                                     output: str = None) -> bool:
        """Probe the target location before the scan starts.

        For S3: does a put + delete of a tiny test object to confirm
        we have write access. For local paths: confirms the path stays
        inside the current directory (unless allow_outside_cwd is set),
        then creates the directory and writes a throwaway file. An explicit
        local report name (out/report.json) also has the names written for
        *output* (json, csv, all; both when None) checked: the report of each
        format and its .sha256, as open_report_file will refuse them.
        """
        if not save_to:
            return True
        if save_to.startswith('s3://'):
            return await self._validate_s3_access(save_to)
        return await self._validate_local_path(save_to, allow_outside_cwd=allow_outside_cwd, output=output)

    async def _validate_s3_access(self, s3_path: str) -> bool:
        """Confirm write access by writing and deleting a test object.

        Needs s3:PutObject on the prefix and s3:DeleteObject on the
        kosty_access_test.txt probe key, so no probe object is left behind.
        """
        try:
            bucket, key_prefix = self._parse_s3_path(s3_path)
            s3_client = self._get_s3_client()
            directory = _s3_directory(key_prefix)
            test_key = f"{directory}/kosty_access_test.txt" if directory else "kosty_access_test.txt"

            await _in_thread(lambda: s3_client.put_object(
                Bucket=bucket, Key=test_key, Body=b'test', ServerSideEncryption='AES256'))
            await _in_thread(lambda: s3_client.delete_object(Bucket=bucket, Key=test_key))
            return True

        except Exception as e:
            error_msg = str(e)
            print("\n❌ S3 access validation failed:", file=sys.stderr)
            if "NoSuchBucket" in error_msg:
                print(f"   • Bucket '{bucket}' does not exist", file=sys.stderr)
            elif "AccessDenied" in error_msg:
                print(f"   • Access denied to bucket '{bucket}'", file=sys.stderr)
                print("   • Ensure you have s3:PutObject and s3:DeleteObject permissions", file=sys.stderr)
            elif "InvalidBucketName" in error_msg:
                print(f"   • Invalid bucket name '{bucket}'", file=sys.stderr)
            else:
                print(f"   • {error_msg}", file=sys.stderr)
            print("\n💡 S3 path format: s3://bucket-name/optional/path/", file=sys.stderr)
            return False

    async def _validate_local_path(self, file_path: str, allow_outside_cwd: bool = False,
                                   output: str = None) -> bool:
        """Confirm we can create files at the target path.

        Network shares get a 10-second timeout — a hung NFS mount would
        otherwise block the entire CLI indefinitely.
        """
        try:
            is_network = self._on_network_share(file_path)
            if is_network:
                print(f"🌐 Detected network path: {file_path}", file=sys.stderr)
                print("   • Testing network connectivity...", file=sys.stderr)

            # resolve() normalizes the path; confinement to the working
            # directory is enforced by confine_local_path(). Same rule as the write
            # (_save_to_local_path): without a report suffix the target is a
            # directory, and the report goes inside it.
            path, is_directory = await self._locate(file_path, allow_outside_cwd, is_network, 10)
            directory = path if is_directory else path.parent
            if not is_directory and not is_network:
                # A link, a FIFO, a hard link or a directory at a name the write will meet
                # (out/report.csv, out/report.json.sha256) was refused only after the whole
                # scan; lstat only, as the write refuses them (the write still checks: a race).
                for file_format in _formats_written(output):
                    report = path.with_suffix(report_extension(file_format))
                    refuse_unwritable_name(report)
                    refuse_unwritable_name(report.with_name(report.name + '.sha256'))
            # A unique name: path.with_suffix('.test') overwrote and then
            # deleted a user's file of that name.
            import uuid
            test_file = directory / f".kosty_write_test_{uuid.uuid4().hex}"

            if is_network:
                await self._create_directory_with_timeout(directory)
                await self._write_test_file_with_timeout(test_file)
                print("   ✅ Network path accessible", file=sys.stderr)
            else:
                directory.mkdir(parents=True, exist_ok=True)
                test_file.write_text('test')
                test_file.unlink()

            return True

        except SaveLocationError as e:
            print(f"\n❌ Path access validation failed:", file=sys.stderr)
            print(f"   • {e}", file=sys.stderr)
            return False
        except PermissionError:
            print(f"\n❌ Path access validation failed:", file=sys.stderr)
            print(f"   • Permission denied to write to '{file_path}'", file=sys.stderr)
            if self._on_network_share(file_path):
                print("   • Check network share permissions and credentials", file=sys.stderr)
            else:
                print("   • Check file system permissions", file=sys.stderr)
            return False
        except (TimeoutError, asyncio.TimeoutError):
            # asyncio.TimeoutError is not the builtin TimeoutError before 3.11.
            print(f"\n❌ Network path access timeout:", file=sys.stderr)
            print(f"   • Network path '{file_path}' is not accessible", file=sys.stderr)
            print("   • Check network connectivity and share availability", file=sys.stderr)
            return False
        except Exception as e:
            print(f"\n❌ Path access validation failed:", file=sys.stderr)
            print(f"   • {e}", file=sys.stderr)
            if self._on_network_share(file_path):
                print("   • Ensure network share is mounted and accessible", file=sys.stderr)
            return False

    def _is_network_path(self, file_path: str) -> bool:
        """Return True for UNC paths and common Unix network mount points."""
        if file_path.startswith('\\\\') or file_path.startswith('//'):
            return True
        return any(file_path.startswith(p) for p in ('/mnt/', '/media/', '/net/', '/Volumes/'))

    def _on_network_share(self, file_path: str) -> bool:
        """_is_network_path of the place written to: `save_to: "~/reports"` with HOME on a share
        (/Volumes/home, //server/home) is on the share. Asked of the value as written, it was a
        local path: its resolve / mkdir / write ran untimed, and a hung share hung kosty."""
        return self._is_network_path(expand_home(file_path))

    @staticmethod
    async def _run_with_timeout(func, timeout: float):
        """Run blocking *func* in a daemon thread and give up after *timeout* seconds.

        A hung network mount (NFS, SMB, /Volumes) blocks the syscall forever.
        With ``with ThreadPoolExecutor()`` the exit of the block waited for the
        hung thread (shutdown(wait=True)), so the timeout never returned; a
        non-daemon worker would also block interpreter exit. A daemon thread is
        abandoned instead. Raises TimeoutError on expiry.
        """
        loop = asyncio.get_running_loop()
        future = loop.create_future()

        def _set(setter, value):
            if not future.done():
                setter(value)

        def deliver(setter, value):
            try:
                loop.call_soon_threadsafe(_set, setter, value)
            except RuntimeError:
                pass  # timed out earlier and the event loop is gone: nobody waits

        def runner():
            try:
                value = func()
            except BaseException as exc:  # forwarded to the awaiting coroutine
                deliver(future.set_exception, exc)
            else:
                deliver(future.set_result, value)

        threading.Thread(target=runner, name='kosty-io', daemon=True).start()
        try:
            return await asyncio.wait_for(future, timeout=timeout)
        except asyncio.TimeoutError as exc:
            raise TimeoutError(f"operation timed out after {timeout}s") from exc

    def run_blocking(self, call, path: str, timeout: float):
        """call() (a filesystem operation on *path*) for a write outside save_file: the reports
        of `audit --profiles`. On a network path, under *timeout* seconds in a daemon thread, as
        save_file's own writes (TimeoutError on expiry; Ctrl-C reaches the main thread while the
        call blocks); a local path is written directly, as before."""
        if not self._on_network_share(path):
            return call()
        from .interrupts import run_async
        return run_async(self._run_with_timeout(call, timeout))

    async def _locate(self, file_path: str, allow_outside_cwd: bool, is_network: bool, timeout: float):
        """(confined resolved path, whether it names a directory) of a local --save-to value.

        On a network path, inside the timeout too: resolve() (lstat of every part) and
        is_dir() (stat) block forever on a hung hard NFS / SMB mount, as the mkdir and the
        write do; they ran before the timed calls, and kosty hung (Ctrl-C included).
        """
        def locate():
            path = confine_local_path(file_path, allow_outside_cwd=allow_outside_cwd)
            return path, _is_directory_target(path, file_path)
        if is_network:
            return await self._run_with_timeout(locate, timeout)
        return locate()

    async def _create_directory_with_timeout(self, directory: Path, timeout: float = 10):
        await self._run_with_timeout(lambda: directory.mkdir(parents=True, exist_ok=True), timeout)

    async def _write_test_file_with_timeout(self, test_file: Path, timeout: float = 10):
        await self._run_with_timeout(lambda: test_file.write_text('test'), timeout)
        await self._run_with_timeout(lambda: test_file.unlink(), timeout)

    async def save_file(self, content: str, filename: str, save_to: str,
                        file_format: str, allow_outside_cwd: bool = False, first: int = 1) -> str:
        """Persist content to the target location and return the final path/URL.

        Every write to a filesystem path (the current directory when save_to
        is empty, a local --save-to path, or a network share) gets a .sha256
        sidecar next to the report (reporter._write_with_hash). S3 uploads get
        no sidecar; S3 keeps its own object checksums.
        """
        if not save_to:
            from .reporter import _write_with_hash
            # a default name (the callers' kosty_<...>_<timestamp>): never another run's report
            return _write_with_hash(content, filename, new_name=True, first=first)

        if save_to.startswith('s3://'):
            return await self._save_to_s3(content, filename, save_to, file_format)
        return await self._save_to_local_path(content, filename, save_to, file_format,
                                               allow_outside_cwd=allow_outside_cwd, first=first)

    async def _save_to_s3(self, content: str, filename: str, s3_path: str, file_format: str) -> str:
        """Upload content to S3 with AES256 SSE and return the s3:// URL."""
        from .interrupts import stop_if_interrupted
        stop_if_interrupted()   # no upload after Ctrl-C / SIGTERM
        bucket, key_prefix = self._parse_s3_path(s3_path)
        last = key_prefix.rstrip('/').rsplit('/', 1)[-1]
        if key_prefix and not key_prefix.endswith('/') and last.lower().endswith(_REPORT_SUFFIXES):
            # An explicit object name, as with a local path: report.json, with
            # the extension of each requested format (report.csv for CSV).
            stem = key_prefix.rsplit('.', 1)[0]
            s3_key = f"{stem}{report_extension(file_format)}" if file_format else key_prefix
        else:
            directory = key_prefix.rstrip('/')
            s3_key = f"{directory}/{filename}" if directory else filename

        content_type = report_content_type(file_format)
        s3_client = self._get_s3_client()
        await _in_thread(lambda: s3_client.put_object(
            Bucket=bucket, Key=s3_key, Body=content.encode('utf-8'), ContentType=content_type,
            ServerSideEncryption='AES256'))
        return f"s3://{bucket}/{s3_key}"

    async def _save_to_local_path(self, content: str, filename: str,
                                   file_path: str, file_format: str,
                                   allow_outside_cwd: bool = False, first: int = 1) -> str:
        """Write content to a local or network path.

        resolve() normalizes the path; confinement to the working directory
        is enforced by confine_local_path() unless allow_outside_cwd is set.
        """
        is_network = self._on_network_share(file_path)
        path, is_directory = await self._locate(file_path, allow_outside_cwd, is_network, 30)

        # A path is a file name only with a report extension: reports/2026.11
        # (a directory not created yet) is a directory, not "2026" + ".11".
        if is_directory:
            final_path = path / filename
        else:
            # An explicit file name serves every requested format: the JSON
            # and the CSV of `--output all --save-to out/report.json` used to
            # land on the same file, the CSV overwriting the JSON.
            final_path = path.with_suffix(report_extension(file_format)) if file_format else path

        from .reporter import _write_with_hash
        # Each file written (the CSV sibling and the .sha256 sidecars too) is confined
        # again and opened without following a symbolic link (open_report_file).
        # The default name in a --save-to directory is never another run's report (a new
        # name_2 ... then); an explicit file name is rewritten, as documented.
        if is_network:
            await self._create_directory_with_timeout(final_path.parent)
            return await self._run_with_timeout(
                lambda: _write_with_hash(content, str(final_path), allow_outside_cwd=allow_outside_cwd,
                                         new_name=is_directory, first=first), 30)
        final_path.parent.mkdir(parents=True, exist_ok=True)
        return _write_with_hash(content, str(final_path), allow_outside_cwd=allow_outside_cwd,
                                new_name=is_directory, first=first)

    @staticmethod
    def _parse_s3_path(s3_path: str) -> tuple:
        """Split 's3://bucket/prefix' into ('bucket', 'prefix')."""
        parts = s3_path[5:].split('/', 1)
        bucket = parts[0]
        key_prefix = parts[1] if len(parts) > 1 else ''
        return bucket, key_prefix
