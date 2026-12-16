"""Keep a tenth of each destination volume free for other uses.

Serializes this process's writers. It cannot reserve blocks against other
processes, concurrent changes to quotas, or unusual filesystem allocation.
"""
import errno
from contextlib import contextmanager
from functools import wraps
from pathlib import Path
import shutil
import threading
from time import sleep
import uuid


WRITES = threading.RLock()
BLOCK = 64 * 1024  # Conservative allocation unit for small files and directories.
INDEX = ".index.sqlite3"


class InsufficientSpace(OSError):
    def __init__(self):
        super().__init__("无法确保目标磁盘保留至少 10% 的空闲空间。请检查磁盘并释放空间后重试。")


def writing(function):
    @wraps(function)
    def guarded(*args, **kwargs):
        with WRITES:
            try:
                return function(*args, **kwargs)
            except OSError as error:
                if (error.errno in (errno.ENOSPC, getattr(errno, "EDQUOT", -1))
                        or getattr(error, "winerror", None) in (39, 112)):
                    raise InsufficientSpace() from None
                raise
    return guarded


def allocated(size):
    return max(1, (size + BLOCK - 1) // BLOCK) * BLOCK


def require(directory, needed=0):
    """Check the actual target volume. Return uncommitted bytes above the floor."""
    try:
        location = Path(directory).resolve()
        while not location.exists():
            if location.parent == location:
                raise OSError
            location = location.parent
            needed += BLOCK
        total, _, free = shutil.disk_usage(location)
    except OSError:
        raise InsufficientSpace() from None
    remaining = free - (total + 9) // 10 - needed - 4 * BLOCK  # Metadata and rounding.
    if total <= 0 or remaining < 0:
        raise InsufficientSpace()
    return remaining


@writing
def mkdir(path, mode=0o777):
    if not path.is_dir():
        require(path)
        path.mkdir(mode=mode, parents=True, exist_ok=True)


@contextmanager
def staging(parent):
    # Windows moves retain the source ACL. Inherit the destination directory's
    # permissions instead of tempfile's owner-only directory permissions.
    require(parent, BLOCK)
    folder = parent / (".pending-" + uuid.uuid4().hex)
    folder.mkdir()
    try:
        yield folder
    finally:
        retry_busy(shutil.rmtree, folder)


def retry_busy(operation, *args, **kwargs):
    """Windows scanners may briefly block rename/replace or temporary cleanup."""
    for attempt in range(5):
        try:
            return operation(*args, **kwargs)
        except PermissionError as error:
            if getattr(error, "winerror", None) not in (5, 32, 33) or attempt == 4:
                raise
            sleep(0.03 * 2**attempt)


def journal(directory):
    """Budget the entire rollback journal, including page checksums and headers."""
    try:
        size = (directory / INDEX).stat().st_size
    except FileNotFoundError:
        size = 0
    return allocated(size + size // 32) + 2 * BLOCK


def index_reserve(directory, text_bytes=0):
    # The SQL writer enforces a hard page cap separately. Leave room before
    # committing a note for the card, search text and B-tree updates.
    return journal(directory) + 2 * 1024**2 + 4 * text_bytes
