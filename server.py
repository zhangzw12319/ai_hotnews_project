"""Serve the local Markdown library and its rebuildable SQLite index."""
import argparse
import ipaddress
import json
import logging
import mimetypes
import re
import socket
import sqlite3
import threading
import uuid
from datetime import datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from shutil import copyfileobj
from urllib.parse import parse_qs, unquote, urlsplit

from catalog import Catalog
from library import BadRequest, Conflict, ITEM_ID, Library, MAX_REQUEST, check_path, read_entry
from vault_backup import create_backup, list_backups, restore_backup, verify_backup

ROOT = Path(__file__).resolve().parent
STATIC = ROOT / "dist"
VAULT = ROOT / "demo-vault"


def local_host(host):
    if not host:
        return False
    if host.lower() in {"localhost", socket.gethostname().lower()}:
        return True
    try:
        address = ipaddress.ip_address(host)
        return address.is_loopback or address.is_private
    except ValueError:
        return False


class Handler(BaseHTTPRequestHandler):
    def json_response(self, status, body):
        encoded = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(encoded)

    def send_file(self, root, relative):
        parts = relative.split("/")
        if any(part in {".", ".."} or re.search(r'[\\:\x00-\x1f]', part) for part in parts):
            raise FileNotFoundError
        path = (root / relative).resolve()
        if not path.is_relative_to(root.resolve()) or not path.is_file():
            raise FileNotFoundError
        with path.open("rb") as stream:
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", mimetypes.guess_type(path.name)[0] or "application/octet-stream")
            self.send_header("Content-Length", str(path.stat().st_size))
            self.send_header("Cache-Control", "no-cache")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            copyfileobj(stream, self.wfile)

    def read_payload(self):
        if self.headers.get_content_type() != "application/json":
            raise BadRequest("请使用 JSON 格式提交")
        length = int(self.headers.get("Content-Length", "0"))
        if not 0 < length <= MAX_REQUEST:
            raise BadRequest("文件过大或内容为空，附件总大小上限为 16 MB")
        payload = json.loads(self.rfile.read(length))
        if not isinstance(payload, dict):
            raise BadRequest("无效的数据格式")
        return payload

    def handle_request(self):
        app = self.server.app
        authority = self.headers.get("Host", "")
        host = urlsplit("//" + authority).hostname
        if not local_host(host):
            self.json_response(403, {"error": "请使用本机名或局域网地址访问"})
            return
        if self.command != "GET":
            origin = self.headers.get("Origin")
            if origin and urlsplit(origin).netloc.lower() != authority.lower():
                self.json_response(403, {"error": "请从本站提交"})
                return
        request = urlsplit(self.path)
        path = unquote(request.path)
        params = {k: v[-1] for k, v in parse_qs(request.query, max_num_fields=16).items()}
        if path.startswith(("/api/backups", "/api/index/")):
            if not ipaddress.ip_address(self.client_address[0]).is_loopback or host not in {"localhost", "127.0.0.1", "::1"}:
                self.json_response(403, {"error": "请在运行网站的电脑上通过 localhost 打开资料维护。"})
                return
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
                result = {"revision": app.catalog.revision()}
            elif match := re.fullmatch(rf"/api/items/({ITEM_ID})", path):
                with app.lock:
                    result = {"item": app.library.detail(match[1])}
            elif match := re.fullmatch(rf"/attachments/({ITEM_ID})/([^/]+)", path):
                with app.lock:
                    folder = app.library.folder(match[1])
                    directory = check_path(folder, folder / "附件")
                    self.send_file(directory, match[2])
                return
            elif path.startswith(("/api/", "/attachments/")):
                raise FileNotFoundError
            else:
                self.send_file(STATIC, path.lstrip("/") or "index.html")
                return
        else:
            payload = self.read_payload()
            with app.lock:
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
        except FileNotFoundError:
            self.json_response(404, {"error": "内容不存在"})
        except Conflict as error:
            self.json_response(409, {"error": str(error)})
        except (BadRequest, ValueError) as error:
            self.json_response(400, {"error": str(error)})
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass
        except (OSError, sqlite3.Error):
            logging.exception("Library operation failed")
            self.json_response(500, {"error": "本地读写失败，请检查磁盘空间和文件权限"})

    do_GET = do_POST = do_PATCH = do_PUT = dispatch


class Application:
    def __init__(self, vault):
        self.library = Library(vault)
        self.lock = threading.RLock()
        self.stop = threading.Event()
        self.backups = vault.parent / (vault.name + "-backups")
        self.restores = vault.parent / (vault.name + "-restored")
        self.library.install_samples()
        self.catalog = Catalog(vault, read_entry)
        self.catalog.sync()

    def maintain(self):
        while not self.stop.wait(30):
            try:
                with self.lock:
                    self.catalog.sync()
            except (OSError, ValueError, sqlite3.Error):
                logging.exception("Library reconciliation failed")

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
            self.restores.mkdir(exist_ok=True)
            dest = self.restores / (datetime.now().strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:8])
            return {**restore_backup(path, dest), "path": str(dest)}
        raise FileNotFoundError


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--vault", type=Path, default=VAULT)
    args = parser.parse_args()
    with ThreadingHTTPServer((args.host, args.port), Handler) as server:
        server.app = Application(args.vault.resolve())
        maintenance = threading.Thread(target=server.app.maintain, daemon=True)
        maintenance.start()
        print(f"Open http://localhost:{args.port}/ on this computer.", flush=True)
        if args.host == "0.0.0.0":
            print("On your trusted Wi-Fi, use your PC's LAN address with the same port.", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.app.stop.set()
            maintenance.join()

