"""Serve the local Markdown library and its rebuildable SQLite index."""
import argparse
import io
import json
import logging
import mimetypes
import os
import re
import socket
import sqlite3
import threading
import uuid
from contextlib import nullcontext
from datetime import datetime
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from shutil import copyfileobj
from time import monotonic
from urllib.parse import parse_qs, quote, unquote, urlsplit

from catalog import Catalog
import disk_guard
import network_policy
from security import Access, COOKIE, LIFETIME
from settings import PRIVATE, REMOTE_PORT
from library import BadRequest, Conflict, ITEM_ID, Library, MAX_REQUEST, attachment_type, check_path, read_entry
from vault_backup import create_backup, list_backups, restore_backup, verify_backup

ROOT = Path(__file__).resolve().parent
STATIC = ROOT / "dist"
VAULT = ROOT / "demo-vault"


PUBLIC = {"/", "/index.html", "/app.js", "/style.css", "/calendar.js", "/calendar.css",
          "/releases.js", "/releases.css", "/security.js", "/security.css"}


class Handler(BaseHTTPRequestHandler):
    timeout = 30

    def log_message(self, *args):
        # BaseHTTPRequestHandler logs peer IPs, paths and search queries by default.
        pass

    def end_headers(self):
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; connect-src 'self'; "
                         "img-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; "
                         "base-uri 'none'; form-action 'self'")
        super().end_headers()

    def json_response(self, status, body, token=None):
        encoded = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        if token is not None:
            self.send_header("Set-Cookie", f"{COOKIE}={token}; Max-Age={LIFETIME if token else 0}; "
                             "Path=/; Secure; HttpOnly; SameSite=Strict")
        self.end_headers()
        self.wfile.write(encoded)

    def send_file(self, root, relative, *, attachment=False):
        parts = relative.split("/")
        if any(part in {".", ".."} or re.search(r'[\\:\x00-\x1f]', part) for part in parts):
            raise FileNotFoundError
        path = check_path(root, root / relative)
        if not path.is_file():
            raise FileNotFoundError
        with path.open("rb") as stream:
            info = os.fstat(stream.fileno())
            if attachment:
                if info.st_nlink != 1:
                    raise FileNotFoundError
                try:
                    mime = attachment_type(relative, stream.read(12))
                except BadRequest:
                    raise FileNotFoundError from None
                stream.seek(0)
            else:
                mime = mimetypes.guess_type(path.name)[0] or "application/octet-stream"
            self.send_response(HTTPStatus.OK)
            if attachment:
                disposition = "inline" if mime.startswith("image/") else "attachment"
                self.send_header("Content-Disposition", f"{disposition}; filename*=UTF-8''{quote(relative)}")
                self.send_header("Content-Security-Policy", "sandbox; default-src 'none'; frame-ancestors 'none'")
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(info.st_size))
            self.end_headers()
            copyfileobj(stream, self.wfile)

    def read_payload(self, limit=MAX_REQUEST):
        if self.headers.get_content_type() != "application/json":
            raise BadRequest("请使用 JSON 格式提交")
        length = int(self.headers.get("Content-Length", "0"))
        if not 0 < length <= limit:
            raise BadRequest("文件过大或内容为空，附件总大小上限为 16 MB")
        payload = json.loads(self.rfile.read(length))
        if not isinstance(payload, dict):
            raise BadRequest("无效的数据格式")
        return payload

    def authorize(self, path):
        mode, access = self.server.mode, self.server.access
        ip, port = self.server.server_address
        client = self.client_address[0]
        headers = self.headers
        host = headers.get("Host", "").lower()
        if len(headers.get_all("Host", [])) != 1:
            raise PermissionError
        node = None
        if mode == "remote":
            node = access.remote_peer(headers) if client == "127.0.0.1" else None
            domain = access.config.get("host")
            if (not node or host not in {domain, domain + ":443", f"{ip}:{port}"} or
                    headers.get_all("X-Forwarded-Host") not in ([domain], [domain + ":443"])):
                raise PermissionError
            origin = "https://" + domain
        else:
            if any(k.lower().startswith(("tailscale-", "x-forwarded-")) for k in headers):
                raise PermissionError
            if mode == "local":
                if client != "127.0.0.1" or host not in {f"localhost:{port}", f"127.0.0.1:{port}"}:
                    raise PermissionError
            elif not (mode == "lan" and host == f"{ip}:{port}" and access.lan_active == ip
                      and monotonic() < access.lan_until
                      and client in access.config["lanClients"] and access.store.current()):
                raise PermissionError
            origin = "http://" + host
        if self.command != "GET" and headers.get_all("Origin") != [origin]:
            raise PermissionError
        if mode != "local" and path.startswith(("/api/security", "/api/backups", "/api/index/")):
            raise PermissionError
        if self.command == "GET" and path in PUBLIC:
            self.send_file(STATIC, path[1:] or "index.html")
            return False
        if node and self.command == "POST" and path == "/api/login":
            code, token = access.login(node, self.read_payload(4096))
            if code == 200:
                self.json_response(200, {"authenticated": True, "mode": mode,
                                         "canEdit": access.session_role(node, token) == "editor"}, token)
            else:
                self.json_response(code, {"error": "请稍后再试" if code == 429 else "用户名或密码错误"})
            return False
        logout = path == "/api/logout" and self.command == "POST"
        role = "editor" if mode == "local" else "reader"
        if node:
            cookie = SimpleCookie(headers.get("Cookie", "")).get(COOKIE)
            self.session = (node, cookie.value if cookie else "")
            role = access.session_role(*self.session, logout=logout)
        self.can_edit = role == "editor"
        if self.command == "GET" and path == "/api/session" or logout:
            self.json_response(200, {"mode": mode, "authenticated": bool(role) and not logout,
                                     "canEdit": self.can_edit and not logout},
                               "" if logout else None)
            return False
        if not role:
            self.json_response(401, {"error": "请重新登录"})
            return False
        if not self.can_edit and self.command != "GET":
            self.json_response(403, {"code": "read_only", "error": "当前为只读访问，无法修改收藏。"})
            return False
        return True

    def security_settings(self, path):
        access = self.server.access
        if not access:
            raise BadRequest("仅默认启动方式可配置远程访问")
        if path == "/api/security":
            if self.command == "POST":
                access.update(self.read_payload(16384))
            elif self.command != "GET":
                raise FileNotFoundError
            self.json_response(200, access.status())
        elif path == "/api/security/accounts" and self.command in {"GET", "POST"}:
            result = access.accounts() if self.command == "GET" else access.change_account(self.read_payload(4096))
            self.json_response(200, result)
        elif self.command in {"PUT", "DELETE"} and (
                match := re.fullmatch(r"/api/security/accounts/([0-9a-f]{32})", path)):
            data = self.read_payload(4096) if self.command == "PUT" else None
            self.json_response(200, access.change_account(data, match[1]))
        elif path == "/api/security/revoke" and self.command == "POST":
            with access.lock:
                access.sessions.clear()
            self.json_response(200, {"ok": True})
        elif path == "/api/security/qr" and self.command == "GET":
            try:
                import qrcode
                from qrcode.image.svg import SvgPathFillImage
            except ImportError:
                raise BadRequest("生成二维码需要安装 qrcode") from None
            url = access.status()["remoteUrl"]
            if not url:
                raise FileNotFoundError
            stream = io.BytesIO()
            qrcode.make(url, image_factory=SvgPathFillImage).save(stream)
            self.send_response(200)
            self.send_header("Content-Type", "image/svg+xml")
            self.send_header("Content-Length", str(stream.tell()))
            self.end_headers()
            self.wfile.write(stream.getvalue())
        else:
            raise FileNotFoundError

    def handle_request(self):
        app = self.server.app
        request = urlsplit(self.path)
        path = unquote(request.path)
        if not self.authorize(path):
            return
        params = {k: v[-1] for k, v in parse_qs(request.query, max_num_fields=16).items()}
        if path.startswith("/api/security"):
            return self.security_settings(path)
        if self.command == "DELETE":
            raise FileNotFoundError
        if path.startswith(("/api/backups", "/api/index/")):
            if self.command == "POST":
                self.read_payload()
            result = app.manage(self.command, path)
        elif self.command == "GET":
            if path == "/api/items":
                result = app.catalog.list(params)
            elif path == "/api/archive":
                result = app.catalog.archive(params)
            elif path == "/api/stats":
                result = app.catalog.stats()
            elif path == "/api/version":
                result = {"revision": app.catalog.revision(), "mode": self.server.mode, "canEdit": self.can_edit}
            elif match := re.fullmatch(rf"/api/items/({ITEM_ID})", path):
                with app.lock:
                    result = {"item": app.library.detail(match[1])}
            elif match := re.fullmatch(rf"/attachments/({ITEM_ID})/([^/]+)", path):
                with app.lock:
                    folder = app.library.folder(match[1])
                    directory = check_path(folder, folder / "附件")
                    self.send_file(directory, match[2], attachment=True)
                return
            elif path.startswith("/art/") and path.endswith(".png"):
                self.send_file(STATIC, path[1:])
                return
            else:
                raise FileNotFoundError
        else:
            payload = self.read_payload()
            access = self.server.access
            remote = self.server.mode == "remote"
            # Recheck after reading the upload, in case access was revoked meanwhile.
            with app.lock, (access.lock if remote else nullcontext()), disk_guard.WRITES:
                if remote and (access.session_role(*self.session) != "editor"
                               or access.remote_peer(self.headers) != self.session[0]):
                    raise PermissionError
                if self.command == "POST" and path == "/api/items":
                    identifier = app.library.create(payload)
                elif match := re.fullmatch(rf"/api/items/({ITEM_ID})", path):
                    identifier = match[1]
                    if self.command == "PUT":
                        app.library.edit(identifier, payload)
                    elif self.command == "PATCH":
                        app.library.set_star(identifier, payload.get("starred"))
                    else:
                        raise FileNotFoundError
                else:
                    raise FileNotFoundError
                app.catalog.update(identifier)
                item = app.library.detail(identifier)
                result = {"item": item, "starred": item["starred"]}
        self.json_response(201 if self.command == "POST" and path == "/api/items" else 200, result)

    def dispatch(self):
        try:
            self.handle_request()
        except PermissionError:
            self.json_response(403, {"error": "当前入口或设备无访问权限"})
        except FileNotFoundError:
            self.json_response(404, {"error": "内容不存在"})
        except Conflict as error:
            self.json_response(409, {"error": str(error)})
        except disk_guard.InsufficientSpace as error:
            self.json_response(507, {"error": str(error)})
        except BadRequest as error:
            self.json_response(400, {"error": str(error)})
        except (ValueError, RecursionError):
            self.json_response(400, {"error": "请求格式无效"})
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass
        except (OSError, sqlite3.Error):
            logging.error("Library operation failed")
            self.json_response(500, {"error": "本地读写失败，请检查磁盘空间和文件权限"})

    do_GET = do_POST = do_PATCH = do_PUT = do_DELETE = dispatch


class Application:
    def __init__(self, vault):
        self.library = Library(vault)
        self.lock = threading.RLock()
        self.stop = threading.Event()
        self.backups = vault.parent / (vault.name + "-backups")
        self.restores = vault.parent / (vault.name + "-restored")
        try:
            self.library.install_samples()
        except disk_guard.InsufficientSpace:
            logging.warning("Skipping initial samples to preserve free disk space")
        self.catalog = Catalog(vault, read_entry)
        try:
            self.catalog.sync()
        except disk_guard.InsufficientSpace:
            logging.warning("Using the existing index to preserve free disk space")

    def maintain(self):
        while not self.stop.wait(30):
            try:
                with self.lock:
                    self.catalog.sync()
            except (OSError, ValueError, sqlite3.Error):
                logging.error("Library reconciliation failed")

    def manage(self, method, path):
        if method == "POST" and path == "/api/index/rebuild":
            with self.lock:
                self.catalog.rebuild()
                return self.catalog.stats()
        if path == "/api/backups":
            if method == "GET":
                return {"backups": list_backups(self.backups)}
            if method == "POST":
                with self.lock:
                    return create_backup(self.library.vault, self.backups)
        match = re.fullmatch(r"/api/backups/([A-Za-z0-9_-]+\.zip)/(verify|restore)", path)
        if method == "POST" and match:
            path = check_path(self.backups, self.backups / match[1])
            if match[2] == "verify":
                return verify_backup(path)
            dest = self.restores / (datetime.now().strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:8])
            return {**restore_backup(path, dest), "path": str(dest)}
        raise FileNotFoundError


class Listener(ThreadingHTTPServer):
    allow_reuse_address = False

    def server_bind(self):
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def handle_error(self, request, client_address):
        logging.error("Request failed")

    def start(self, app, mode, access):
        self.app, self.mode, self.access = app, mode, access
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def close(self):
        self.shutdown()
        self.server_close()


def manage_lan(app, access, port):
    listener = None
    try:
        while not app.stop.is_set():
            access.refresh.clear()
            config = access.config
            ip = config.get("lanAddress")
            if ip and access.store.current() and network_policy.matches(
                    ip, config["lanClients"], config["network"]) and config is access.config:
                if listener and listener.server_address[0] != ip:
                    listener.close()
                    listener = None
                if not listener:
                    try:
                        listener = Listener((ip, port), Handler)
                        listener.start(app, "lan", access)
                    except OSError:
                        logging.error("Cannot start home network listener")
                if listener and config is access.config:
                    access.lan_until = monotonic() + 12
                    access.lan_active = ip
            elif listener:
                access.lan_active = ""
                listener.close()
                listener = None
            access.refresh.wait(5)
    finally:
        if listener:
            listener.close()


def main(isolated_access=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", choices=["127.0.0.1", "localhost"], help="Force local-only access")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--vault", type=Path, default=VAULT)
    args = parser.parse_args()
    if isolated_access is None and (PRIVATE / "active").exists() and not args.host and args.vault == VAULT:
        parser.error("Shiwen isolation is active. Use start.cmd to start the dedicated task.")
    if args.port == REMOTE_PORT:
        parser.error("This port is reserved for the private HTTPS listener")
    try:
        server = Listener(("127.0.0.1", args.port), Handler)
    except OSError:
        parser.exit(1, "Port unavailable. Check whether Shiwen is already running.\n")
    with server:
        app = server.app = Application(args.vault.resolve())
        server.mode = "local"
        server.access = None
        remote = None
        if not args.host and args.port == 8765 and args.vault == VAULT:
            access = server.access = isolated_access or Access()
            try:
                remote = Listener(("127.0.0.1", REMOTE_PORT), Handler)
                remote.start(app, "remote", access)
            except OSError:
                access.remote_available = False
                logging.error("Private HTTPS listener unavailable")
            lan = threading.Thread(target=manage_lan, args=(app, access, args.port), daemon=True)
            lan.start()
        maintenance = threading.Thread(target=app.maintain, daemon=True)
        maintenance.start()
        print(f"Open http://localhost:{args.port}/ on this computer.", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            app.stop.set()
            if server.access:
                access.refresh.set()
                lan.join()
            if remote:
                remote.close()
            maintenance.join()


if __name__ == "__main__":
    main()

