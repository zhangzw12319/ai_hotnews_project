"""Windows user-private configuration and local Tailscale service discovery."""
import base64
import ctypes as ct
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path

from library import BadRequest, atomic_text
from disk_guard import mkdir

REMOTE_PORT = 8766
ROOT = Path(__file__).resolve().parent
SCOPE = hashlib.sha256(os.path.normcase(str(ROOT)).encode()).hexdigest()[:24]
PRIVATE = Path(ROOT.anchor) / ("ShiwenPrivate-" + SCOPE)


class _Blob(ct.Structure):
    _fields_ = [("size", ct.c_uint32), ("data", ct.c_void_p)]


def _dpapi(data, *, decrypt=False):
    # CRYPTPROTECT_UI_FORBIDDEN, current Windows user (never LOCAL_MACHINE).
    if os.name != "nt":
        raise OSError("Windows DPAPI required")
    buffer = ct.create_string_buffer(data)
    source, target = _Blob(len(data), ct.addressof(buffer)), _Blob()
    crypt = ct.windll.crypt32
    function = crypt.CryptUnprotectData if decrypt else crypt.CryptProtectData
    if not function(ct.byref(source), None, None, None, None, 1, ct.byref(target)):
        raise ct.WinError()
    try:
        return ct.string_at(target.data, target.size)
    finally:
        ct.windll.kernel32.LocalFree(ct.c_void_p(target.data))


class Settings:
    def __init__(self, path=None):
        # A second checkout must never inherit another library's remote authorization.
        self.path = path or Path(os.environ.get("LOCALAPPDATA", Path.home())) / "Shiwen" / SCOPE / "security.dat"
        self.saved = None

    def read(self):
        try:
            data = self.path.read_bytes()
        except FileNotFoundError:
            return {}
        config = json.loads(_dpapi(base64.b64decode(data, validate=True), decrypt=True))
        if (not isinstance(config, dict) or type(config.get("version")) is not int
                or config["version"] not in (1, 2, 3)):
            raise ValueError("配置版本不兼容")
        self.saved = data
        return config

    def current(self):
        try:
            return self.path.read_bytes() == self.saved
        except FileNotFoundError:
            return self.saved is None
        except OSError:
            return False

    def write(self, config):
        data = base64.b64encode(_dpapi(json.dumps(dict(config, version=3)).encode()))
        mkdir(self.path.parent, mode=0o700)
        if not self.current():
            raise BadRequest("安全配置已变化，请重启拾闻后重试")
        atomic_text(self.path, data.decode("ascii"))
        self.saved = data


def _tailscale(*args):
    exe = Path(os.environ["ProgramFiles"]) / "Tailscale" / "tailscale.exe"
    result = subprocess.run([exe, *args, "--json"], capture_output=True, timeout=4,
                            creationflags=subprocess.CREATE_NO_WINDOW, check=True)
    return json.loads(result.stdout) or {}


def tailnet():
    """Map Serve source addresses to stable, same-owner node IDs. Fail closed."""
    try:
        status = _tailscale("status")
        me = status["Self"]
        host = me["DNSName"].rstrip(".").lower()
        login = status["User"][str(me["UserID"])]["LoginName"]
        if (status["BackendState"] != "Running" or not me["Online"] or not login
                or not re.fullmatch(r"[a-z0-9-]+\.[a-z0-9.-]+\.ts\.net", host)):
            return {}
        peers = [p for p in (status.get("Peer") or {}).values()
                 if p["UserID"] == me["UserID"] and p.get("ID") and not p.get("Expired")]
        devices = [{"id": p["ID"], "name": p["DNSName"].split(".")[0],
                    "online": p["Online"]} for p in peers]
        addresses = {ip: p["ID"] for p in peers for ip in p["TailscaleIPs"]}
        serve = _tailscale("serve", "status")
        web = (serve.get("Web") or {}).get(host + ":443", {})
        proxy = web.get("Handlers", {}).get("/", {}).get("Proxy", "")
        ready = (set(web.get("Handlers", {})) == {"/"}
                 and proxy.rstrip("/") == f"http://127.0.0.1:{REMOTE_PORT}"
                 and (serve.get("TCP") or {}).get("443", {}).get("HTTPS")
                 and not any((serve.get("AllowFunnel") or {}).values()))
        return dict(host=host, login=login, devices=devices, addresses=addresses, ready=bool(ready))
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError, AttributeError):
        return {}
