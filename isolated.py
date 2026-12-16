"""Entry point for the dedicated Windows task. Never launched as administrator."""
import base64
import ctypes
import json
import sys
import time
import uuid
from pathlib import Path

import disk_guard
import server
from security import Access, load_config
from settings import PRIVATE, ROOT, SCOPE, Settings
from tailnet_state import snapshot

STATE = PRIVATE / "state"
DATA = (server.VAULT, ROOT / "demo-vault-backups", ROOT / "demo-vault-restored", STATE)


def check_permissions(*, installing=False):
    # Verify actual kernel access, not the read-only attribute reported by os.access.
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    user = ctypes.create_unicode_buffer(256)
    if (not ctypes.windll.advapi32.GetUserNameW(user, ctypes.byref(ctypes.c_uint(256)))
            or user.value.lower() != "sw_" + SCOPE[:12] or ctypes.windll.shell32.IsUserAnAdmin()):
        raise PermissionError("Incorrect task identity")
    kernel.CreateFileW.restype = ctypes.c_void_p

    def denied(path, requested):
        handle = kernel.CreateFileW(str(path), requested, 7, None, 3, 0x02000000, None)
        if handle != ctypes.c_void_p(-1).value:
            kernel.CloseHandle(ctypes.c_void_p(handle))
            raise PermissionError("Unexpected access")
        if ctypes.get_last_error() != 5:
            raise OSError("Cannot verify ACL")

    for path in (ROOT, ROOT / "server.py", ROOT / "dist" / "app.js", PRIVATE):
        denied(path, 2)  # FILE_WRITE_DATA / FILE_ADD_FILE
    for directory in (PRIVATE, *DATA):
        if not directory.is_dir() or directory.resolve() != directory:
            raise PermissionError("Unexpected data directory")
    for directory in DATA:
        try:
            disk_guard.require(directory, disk_guard.BLOCK)
        except disk_guard.InsufficientSpace:
            if installing:
                raise
            continue
        probe = directory / (".pending-" + uuid.uuid4().hex)
        probe.touch(exist_ok=False)
        try:
            denied(probe, 32)  # FILE_EXECUTE
        finally:
            probe.unlink()


def prepare(store):
    """Consume a single anonymous pipe from the owner. No decrypted file or argv."""
    try:
        check_permissions(installing=True)
    except OSError:
        return 21
    try:
        data = base64.b64decode(sys.stdin.buffer.readline(1024 * 1024).strip(), validate=True)
        config = load_config(json.loads(data))
        if store.path.exists():
            return 23
        store.write(config)
        if load_config(store.read())["accounts"] != config["accounts"]:
            return 24
    except (OSError, ValueError, KeyError):
        return 24
    return 0


def main():
    store = Settings(STATE / "security.dat")
    if sys.argv[1:] == ["--prepare"]:
        return prepare(store)
    if len(sys.argv) != 1 or not store.path.is_file():
        return 25
    check_permissions()
    # Optional, owner-installed dependencies. The task has read-only access here.
    packages = PRIVATE / "packages"
    if packages.is_dir() and packages.resolve() == packages:
        sys.path.append(str(packages))
    access = Access(store, network=snapshot)
    if access.store is None:
        return 26
    hold = PRIVATE / "installing"
    if hold.exists():
        # Check as the actual batch identity before the installer stops the old listener.
        if access.config.get("enabled"):
            for _ in range(15):
                net = snapshot(strict=True)
                if net.get("ready") and net.get("host") == access.config.get("host"):
                    break
                time.sleep(1)
            else:
                return 32 if net else 33
        for folder in server.VAULT.iterdir():
            if folder.is_dir() and (folder / "收藏.md").is_file():
                with (folder / "收藏.md").open("rb"):
                    pass
        (STATE / "ready").touch(exist_ok=False)
        for _ in range(60):
            if not hold.exists():
                break
            time.sleep(0.5)
        else:
            return 27
    server.main(access)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        # Return only a source location and error number to the installer.
        frame = error.__traceback__
        while frame.tb_next:
            frame = frame.tb_next
        module = Path(frame.tb_frame.f_code.co_filename).stem
        files = ["isolated", "server", "library", "catalog", "security", "disk_guard", "settings"]
        index = files.index(module) + 1 if module in files else 8
        number = getattr(error, "winerror", None) or getattr(error, "sqlite_errorcode", 0)
        sys.exit(index * 10000000 + frame.tb_lineno * 1000 + number)
