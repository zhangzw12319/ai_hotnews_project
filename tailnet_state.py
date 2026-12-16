"""Publish Tailscale discovery from its owner to the website, in memory only.

Both scheduled tasks run non-interactively in Windows session zero. The owner
has no HTTP listener and accepts no requests from the web process.
"""
import ctypes as ct
import hashlib
import json
import re
import struct
import time
from contextlib import contextmanager

from settings import PRIVATE, SCOPE, tailnet

SIZE = 256 * 1024
HEADER = struct.Struct("<dI32s")
NAME = "Local\\Shiwen-" + SCOPE


class Attributes(ct.Structure):
    _fields_ = [("length", ct.c_uint32), ("descriptor", ct.c_void_p), ("inherit", ct.c_int)]


@contextmanager
def shared_page(publish):
    owner, worker = (PRIVATE / "active").read_text("ascii").split()
    if not all(re.fullmatch(r"S-1-5-21-(?:\d+-){3}\d+", sid) for sid in (owner, worker)):
        raise ValueError
    kernel = ct.WinDLL("kernel32", use_last_error=True)
    adv = ct.WinDLL("advapi32", use_last_error=True)
    kernel.CreateFileMappingW.restype = kernel.OpenFileMappingW.restype = kernel.MapViewOfFile.restype = ct.c_void_p
    descriptor = ct.c_void_p()
    handle = view = None
    try:
        if publish:
            # The server can only read the page and its owner SID.
            # A batch token's default owner can be a group. Pin the actual publisher.
            acl = f"O:{owner}D:P(A;;GA;;;{owner})(A;;0x20004;;;{worker})"
            if not adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(acl, 1, ct.byref(descriptor), None):
                raise ct.WinError(ct.get_last_error())
            attrs = Attributes(ct.sizeof(Attributes), descriptor, 0)
            handle = kernel.CreateFileMappingW(ct.c_void_p(-1), ct.byref(attrs), 4, 0, SIZE, NAME)
            if ct.get_last_error() == 183:
                raise OSError("State publisher already running")
        else:
            handle = kernel.OpenFileMappingW(0x20004, False, NAME)
            actual, expected = ct.c_void_p(), ct.c_void_p()
            if not handle:
                raise ct.WinError(ct.get_last_error())
            error = adv.GetSecurityInfo(ct.c_void_p(handle), 6, 1, ct.byref(actual), None,
                                        None, None, ct.byref(descriptor))
            if error:
                raise ct.WinError(error)
            try:
                if not adv.ConvertStringSidToSidW(owner, ct.byref(expected)) or not adv.EqualSid(actual, expected):
                    raise OSError("Unexpected publisher")
            finally:
                kernel.LocalFree(expected)
        if handle:
            view = kernel.MapViewOfFile(ct.c_void_p(handle), 2 if publish else 4, 0, 0, SIZE)
        if not view:
            raise ct.WinError(ct.get_last_error())
        yield view
    finally:
        if view:
            kernel.UnmapViewOfFile(ct.c_void_p(view))
        if handle:
            kernel.CloseHandle(ct.c_void_p(handle))
        kernel.LocalFree(descriptor)


def snapshot(*, strict=False):
    try:
        with shared_page(False) as page:
            stamp, length, digest = HEADER.unpack(ct.string_at(page, HEADER.size))
            if not 0 <= time.monotonic() - stamp < 12 or not 0 < length <= SIZE - HEADER.size:
                return {}
            data = ct.string_at(page + HEADER.size, length)
            return json.loads(data) if hashlib.sha256(data).digest() == digest else {}
    except (OSError, ValueError):
        if strict:
            raise
        return {}


if __name__ == "__main__":
    with shared_page(True) as page:
        while True:
            data = json.dumps(tailnet()).encode()
            if len(data) > SIZE - HEADER.size:
                data = b"{}"
            ct.memmove(page + HEADER.size, data, len(data))
            meta = HEADER.pack(time.monotonic(), len(data), hashlib.sha256(data).digest())
            ct.memmove(page, meta, len(meta))
            time.sleep(4)
