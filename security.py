"""Access decisions are based on the listener, never on a client-selected role."""
import hashlib
import re
import secrets
import threading
import unicodedata
from time import monotonic

import network_policy
from library import BadRequest
from settings import Settings, tailnet

LIFETIME = 7 * 86400
COOKIE = "__Host-shiwen"
MAX_ACCOUNTS = 5


def derive(password, salt):
    return hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=2**17,
                          r=8, p=1, maxmem=192 * 1024**2).hex()


def name_key(name):
    if not isinstance(name, str) or not 1 <= len(name) <= 64 or not name.isprintable() or name != name.strip():
        raise BadRequest("用户名须为 1 至 64 个可显示字符")
    return unicodedata.normalize("NFKC", name).casefold()


def is_hex(value, size):
    return isinstance(value, str) and len(value) == size and bool(re.fullmatch("[0-9a-f]+", value))


def load_config(config):
    # Migrate in memory only. The next successful edit persists the original verifier.
    if not config:
        return {"accounts": {}}
    if config["version"] == 1 and "accounts" not in config:
        record = {k: config.pop(k) for k in ("username", "salt", "hash") if k in config}
        config["accounts"] = {secrets.token_hex(16): record} if "hash" in record or "salt" in record else {}
        config["version"] = 2
    accounts = config.get("accounts")
    if (config["version"] not in (2, 3) or {"username", "salt", "hash", "password"} & config.keys()
            or not isinstance(accounts, dict) or len(accounts) > MAX_ACCOUNTS
            or (config.get("enabled") and not accounts)):
        raise ValueError
    names = set()
    for key, record in accounts.items():
        if config["version"] == 2 and isinstance(record, dict):
            record.setdefault("role", "editor")
        if (not is_hex(key, 32) or not isinstance(record, dict)
                or record.keys() != {"username", "salt", "hash", "role"}
                or record["role"] not in ("editor", "reader")
                or not is_hex(record["salt"], 32) or not is_hex(record["hash"], 128)):
            raise ValueError
        names.add(name_key(record["username"]))
    if len(names) != len(accounts):
        raise ValueError
    config["version"] = 3
    return config


class Access:
    def __init__(self, settings=None, network=None):
        self.store = settings or Settings()
        self.network = network
        self.lock = threading.RLock()
        self.sessions, self.failures = {}, {}
        self.lan_active = ""
        self.lan_until = 0
        self.remote_available = True
        self.net = {}
        self.checked = 0
        self.refresh = threading.Event()
        try:
            self.config = load_config(self.store.read())
        except (ValueError, OSError, RecursionError):
            self.config = {}
            self.store = None  # Never overwrite an unreadable credential file.

    def _checked(self):
        if self.store is None or not self.store.current():
            raise BadRequest("安全配置已变化或无法解密，已关闭外部访问。请检查配置并重启拾闻。")
        return self.config

    @staticmethod
    def _summary(c):
        accounts = [dict(id=key, username=a["username"], role=a["role"]) for key, a in c["accounts"].items()]
        return dict(accounts=accounts, configured=bool(accounts), enabled=c.get("enabled", False))

    def accounts(self):
        with self.lock:
            return self._summary(self._checked())

    def change_account(self, data, key=None):
        with self.lock:
            c = self._checked().copy()
            accounts = c["accounts"] = c["accounts"].copy()
            if key is not None and key not in accounts:
                raise FileNotFoundError
            if data is None:
                if key is None:
                    raise BadRequest("请选择需要删除的账号")
                del accounts[key]
                if not accounts:
                    c["enabled"] = False
            else:
                if key is None and len(accounts) >= MAX_ACCOUNTS:
                    raise BadRequest(f"最多可添加 {MAX_ACCOUNTS} 个账号，请先删除不再使用的账号")
                name, password = data.get("username"), data.get("password", "")
                if not isinstance(name, str) or not isinstance(password, str):
                    raise BadRequest("账号或密码格式错误")
                name = name.strip()
                normalized = name_key(name)
                if any(k != key and name_key(a["username"]) == normalized for k, a in accounts.items()):
                    raise BadRequest("用户名已存在，请换一个")
                record = dict(accounts.get(key, {}), username=name)
                record["role"] = data.get("role", record.get("role", "reader"))
                if record["role"] not in ("reader", "editor"):
                    raise BadRequest("账号权限须为只读或可编辑")
                if key is None or password:
                    if not 15 <= len(password) <= 128 or len(set(password)) < 5:
                        raise BadRequest("请使用 15 至 128 位不易猜测的长密码，避免简单重复")
                    salt = secrets.token_hex(16)
                    record.update(salt=salt, hash=derive(password, salt))
                key = key or secrets.token_hex(16)
                accounts[key] = record
            self.store.write(c)
            self.config = c
            self.refresh.set()
            self.sessions = {k: v for k, v in self.sessions.items() if k[1] != key}
            return self._summary(c)

    def status(self):
        if not self.remote_available:
            raise BadRequest("远程专用端口被占用，请检查端口并重启拾闻。")
        with self.lock:
            c = self._checked()
            net = self.discover()
        return dict(**self._summary(c), trustedDevices=c.get("trustedDevices", []),
                    devices=net.get("devices", []), tailscaleOnline=bool(net),
                    httpsReady=net.get("ready", False),
                    remoteUrl="https://" + net["host"] + "/" if net.get("ready") else "",
                    lanClients=c.get("lanClients", []), lanActive=bool(self.lan_active and monotonic() < self.lan_until),
                    lanAddress=c.get("lanAddress") or network_policy.suggested_address())

    def discover(self):
        # A shared snapshot already has its own expiry. Never extend it locally.
        if self.network:
            return self.network()
        with self.lock:
            if not self.checked or monotonic() - self.checked >= 5:
                self.net = tailnet()
                self.checked = monotonic()
            return self.net

    def update(self, data):
        with self.lock:
            if not self.remote_available:
                raise BadRequest("远程专用端口被占用，请检查后重启拾闻")
            if data.keys() - {"enabled", "trustedDevices", "lanClients", "lanAddress"}:
                raise BadRequest("请刷新页面，到账号管理中修改账号")
            c = self._checked().copy()
            if "lanClients" in data or "lanAddress" in data:
                clients = data.get("lanClients", c.get("lanClients", []))
                address = data.get("lanAddress", c.get("lanAddress", ""))
                if not isinstance(clients, list) or not isinstance(address, str):
                    raise BadRequest("请检查家庭网络设置")
                if (clients, address) != (c.get("lanClients"), c.get("lanAddress")):
                    if clients and c.get("lanClients") and not network_policy.matches(
                            c["lanAddress"], c["lanClients"], c["network"]):
                        raise BadRequest("家庭网络已变化。请清空旧清单并保存，再确认新网络。")
                    try:
                        mark = network_policy.enroll(address, clients) if clients else ""
                    except ValueError as error:
                        raise BadRequest(str(error)) from None
                    c.update(lanClients=clients, lanAddress=address if clients else "", network=mark)
            enabled = data.get("enabled", c.get("enabled", False))
            trusted = data.get("trustedDevices", c.get("trustedDevices", []))
            if type(enabled) is not bool or not isinstance(trusted, list) or not all(
                    isinstance(key, str) and key for key in trusted):
                raise BadRequest("请检查授权设备")
            if enabled:
                self.checked = 0
                net = self.discover()
                if not c["accounts"] or not trusted:
                    raise BadRequest("请先添加账号并勾选受信任设备")
                if not net.get("ready") or not set(trusted) <= set(net["addresses"].values()):
                    raise BadRequest("请先检查 Tailscale Serve 私有 HTTPS 和授权设备")
                c["host"] = net["host"]
            c.update(enabled=enabled, trustedDevices=trusted)
            self.store.write(c)
            self.config = c
            self.sessions.clear()
            self.lan_active = ""
            self.refresh.set()

    def remote_peer(self, headers):
        with self.lock:
            c = self.config
            if not c.get("enabled") or not self.store.current():
                return None
            net = self.discover()
            if not net.get("ready") or c["host"] != net["host"]:
                return None
            # Only called on the dedicated loopback listener. Serve replaces these headers.
            expected = {"X-Forwarded-Proto": "https", "Tailscale-User-Login": net["login"]}
            if "Tailscale-Funnel-Request" in headers or any(
                    headers.get_all(k) != [v] for k, v in expected.items()):
                return None
            source = headers.get_all("X-Forwarded-For", [])
            node = net["addresses"].get(source[0]) if len(source) == 1 else None
            return node if node in c["trustedDevices"] else None

    def login(self, node, data):
        # Serialize memory-hard checks and bound retries per approved device.
        with self.lock:
            now = monotonic()
            attempts = [t for t in self.failures.get(node, []) if now - t < 300]
            if len(attempts) >= 5:
                return 429, ""
            c = self.config
            name = data.get("username")
            password = data.get("password")
            if not c.get("enabled") or node not in c["trustedDevices"] or not self.store.current():
                return 401, ""
            accounts = c["accounts"]
            key = next((k for k, a in accounts.items() if a["username"] == name), None)
            # Check one verifier even for unknown names, with the same device-wide retry budget.
            record = accounts[key] if key else next(iter(accounts.values()))
            if (not isinstance(password, str) or len(password) > 128
                    or not secrets.compare_digest(derive(password, record["salt"]), record["hash"])
                    or not key):
                self.failures[node] = attempts + [now]
                return 401, ""
            # A successful login to one account cannot reset the other accounts' retry budget.
            self.failures[node] = attempts
            token = secrets.token_urlsafe(32)
            self.sessions[node, key] = token, now + LIFETIME
            return 200, token

    def session_role(self, node, token, logout=False):
        with self.lock:
            for key, (saved, expires) in self.sessions.items():
                if (key[0] == node and expires > monotonic() and token.isascii()
                        and secrets.compare_digest(saved, token)):
                    if logout:
                        del self.sessions[key]
                    return self.config["accounts"][key[1]]["role"]
            return None
