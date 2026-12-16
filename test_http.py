"""Exercise the real HTTP handlers using only loopback, disposable data and simulated Serve."""
import base64
import json
import secrets
import tempfile
import unittest
from http.client import HTTPConnection
from pathlib import Path
from time import monotonic
from unittest.mock import patch
from urllib.parse import quote

import disk_guard
from security import Access
from server import Application, Handler, Listener
from settings import Settings

ACCOUNTS = "/api/security/accounts"


class HttpTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent)
        self.addCleanup(disk_guard.retry_busy, tmp.cleanup)
        with patch("server.Library.install_samples"):
            app = Application(Path(tmp.name) / "vault")
        self.domain = "desktop.example.ts.net"
        self.forward = {"Host": self.domain, "X-Forwarded-Host": self.domain,
                        "X-Forwarded-Proto": "https", "X-Forwarded-For": "192.0.2.10",
                        "Tailscale-User-Login": "owner@example.invalid"}
        net = dict(host=self.domain, login=self.forward["Tailscale-User-Login"], ready=True,
                   addresses={"192.0.2.10": "phone", "192.0.2.11": "stranger"})
        self.access = Access(Settings(Path(tmp.name) / "test.dat"), network=lambda: net)
        for mock in (patch("security.network_policy.suggested_address", return_value=""),
                     patch("settings._dpapi", side_effect=lambda data, **kwargs: data)):
            mock.start()
            self.addCleanup(mock.stop)
        self.servers = {}
        for mode in ("local", "lan", "remote"):
            listener = Listener(("127.0.0.1", 0), Handler)
            listener.start(app, mode, self.access)
            self.servers[mode] = listener
            self.addCleanup(listener.close)

    def call(self, mode, path, code, data=None, *, method=None, **headers):
        port = self.servers[mode].server_port
        method = method or ("GET" if data is None else "POST")
        h = self.forward.copy() if mode == "remote" else {"Host": f"127.0.0.1:{port}"}
        if data is not None:
            h["Content-Type"] = "application/json"
        if method != "GET":
            h["Origin"] = ("https://" if mode == "remote" else "http://") + h["Host"]
        h.update(headers)
        h = {k: v for k, v in h.items() if v is not None}
        conn = HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request(method, path, None if data is None else json.dumps(data), headers=h)
            r = conn.getresponse()
            body = r.read()
            self.assertEqual(r.status, code, (mode, method, path))
            self.assertEqual(r.headers["Cache-Control"], "no-store")
            self.assertEqual(r.headers["X-Content-Type-Options"], "nosniff")
            self.assertEqual(r.headers["Cross-Origin-Resource-Policy"], "same-origin")
            self.assertIn("frame-ancestors 'none'", r.headers["Content-Security-Policy"])
            return r.headers, body
        finally:
            conn.close()

    def accounts(self, data=None, *, path=ACCOUNTS, method=None):
        _, body = self.call("local", path, 200, data, method=method)
        result = json.loads(body)
        self.assertEqual(set(result), {"accounts", "enabled", "configured"})
        self.assertIs(result["configured"], bool(result["accounts"]))
        for account in result["accounts"]:
            self.assertEqual(set(account), {"id", "username", "role"})
        if data and data.get("password"):
            self.assertNotIn(data["password"].encode(), body)
        return result

    def test_account_lifecycle(self):
        first = dict(username="reader", password=secrets.token_urlsafe(20))
        second = dict(username="guest", password=secrets.token_urlsafe(20))
        self.assertEqual(self.accounts()["accounts"], [])
        for invalid in ({"username": first["username"]}, {"password": first["password"]},
                        {"accounts": [first]}):
            self.call("local", "/api/security", 400, invalid)
        item = ACCOUNTS + "/" + self.accounts(first)["accounts"][0]["id"]
        created = self.accounts(second)
        self.assertEqual(created, self.accounts())
        self.assertFalse(created["enabled"])
        self.assertEqual({a["username"] for a in created["accounts"]}, {"reader", "guest"})
        self.assertEqual({a["role"] for a in created["accounts"]}, {"reader"})
        self.call("local", "/api/security", 200, dict(enabled=True, trustedDevices=["phone"]))
        _, body = self.call("local", "/api/security", 200)
        status = json.loads(body)
        self.assertEqual(status["accounts"], created["accounts"])
        self.assertTrue(status["enabled"] and status["configured"])
        self.assertFalse({"username", "password", "hash", "salt"} & status.keys())

        def login(account):
            headers, _ = self.call("remote", "/api/login", 200, account)
            return headers["Set-Cookie"].split(";")[0]

        cookie = login(first)
        first["username"] = "renamed"
        self.accounts(dict(first, password=""), path=item, method="PUT")
        self.call("remote", "/api/items", 401, Cookie=cookie)
        cookie = login(first)
        changed = dict(first, password=secrets.token_urlsafe(20))
        self.accounts(changed, path=item, method="PUT")
        self.call("remote", "/api/items", 401, Cookie=cookie)
        self.call("remote", "/api/login", 401, first)
        cookie = login(changed)
        remaining = self.accounts(path=item, method="DELETE")
        self.assertTrue(remaining["enabled"])
        self.call("remote", "/api/items", 401, Cookie=cookie)
        self.call("local", item, 404, first, method="PUT")
        self.call("local", item, 404, method="DELETE")
        login(second)
        last = ACCOUNTS + "/" + remaining["accounts"][0]["id"]
        self.assertEqual(self.accounts(path=last, method="DELETE"),
                         dict(accounts=[], enabled=False, configured=False))
        self.call("remote", "/", 403)

    def test_access_boundaries(self):
        self.call("local", "/api/session", 200)
        self.call("local", "/api/security", 403, Host="untrusted.invalid")
        self.call("local", "/api/security", 403, {}, Origin="https://untrusted.invalid")
        self.call("local", "/api/backups", 403, **self.forward)
        self.call("remote", "/", 403)
        self.call("lan", "/", 403)
        credentials = dict(username="writer", password=secrets.token_urlsafe(20))
        item = ACCOUNTS + "/" + self.accounts(dict(credentials, role="editor"))["accounts"][0]["id"]
        _, body = self.call("local", "/api/security", 200, dict(enabled=True, trustedDevices=["phone"]))
        self.assertNotIn(credentials["password"].encode(), body)
        self.call("remote", "/", 200)
        self.call("remote", "/", 403, **{"X-Forwarded-For": "192.0.2.11"})
        self.call("remote", "/", 403, Host="localhost")
        self.call("remote", "/", 403, **{"X-Forwarded-Host": "untrusted.invalid"})
        for path in ("/api/version", "/api/stats", "/api/archive", "/api/items", "/attachments/x/a.pdf"):
            self.call("remote", path, 401)
        self.call("remote", "/api/login", 403, credentials, Origin="http://" + self.domain)
        headers, body = self.call("remote", "/api/login", 200, credentials)
        self.assertTrue(json.loads(body)["canEdit"])
        cookie = headers["Set-Cookie"]
        for flag in ("HttpOnly", "Secure", "SameSite=Strict", "Path=/"):
            self.assertIn(flag, cookie)
        session = {"Cookie": cookie.split(";")[0]}
        _, body = self.call("remote", "/api/items", 201, dict(note="temporary", files=[
            {"name": "sample.pdf", "data": "JVBERi0xLjcK"}]), **session)
        self.call("remote", "/api/items", 200, **session)
        file = json.loads(body)["item"]["files"][0]
        self.call("remote", file["url"], 401)
        self.call("remote", file["url"], 200, **session)
        for path in ("/api/backups", "/api/index/rebuild", "/api/security", "/api/security/qr"):
            self.call("remote", path, 403, **session)
        self.allow_lan()
        self.call("lan", "/api/items", 200)
        self.call("lan", "/api/backups", 403)
        self.call("lan", "/api/security", 403)
        self.call("lan", ACCOUNTS, 403)
        self.call("remote", ACCOUNTS, 403, **session)
        for path, method, data in ((ACCOUNTS, "POST", credentials),
                                   (item, "PUT", credentials), (item, "DELETE", None)):
            self.call("remote", path, 403, data, method=method, **session)
            self.call("lan", path, 403, data, method=method)
            for origin in (None, "https://untrusted.invalid"):
                self.call("local", path, 403, data, method=method, Origin=origin)
        self.access.lan_until = 0
        self.call("lan", "/api/items", 403)
        self.call("local", "/api/security/revoke", 200, {})
        self.call("remote", "/api/stats", 401, **session)

    def allow_lan(self):
        self.access.lan_active = "127.0.0.1"
        self.access.lan_until = monotonic() + 30
        self.access.config["lanClients"] = ["127.0.0.1"]

    def test_downgrade_and_read_only_access(self):
        login = dict(username="writer", password=secrets.token_urlsafe(20))
        key = self.accounts(dict(login, role="editor"))["accounts"][0]["id"]
        self.call("local", "/api/security", 200, dict(enabled=True, trustedDevices=["phone"]))
        headers, _ = self.call("remote", "/api/login", 200, login)
        session = {"Cookie": headers["Set-Cookie"].split(";")[0]}
        _, body = self.call("remote", "/api/items", 201, dict(note="original"), **session)
        item = json.loads(body)["item"]
        path = "/api/items/" + item["id"]
        edit = dict(note="edited", revision=item["revision"])
        _, body = self.call("remote", path, 200, edit, method="PUT", **session)
        self.assertEqual(json.loads(body)["item"]["note"], "edited")
        self.call("remote", path, 200, dict(starred=True), method="PATCH", **session)
        with patch("disk_guard.require", side_effect=disk_guard.InsufficientSpace):
            self.call("remote", "/api/items", 401, edit)
            self.call("remote", "/api/items", 507, edit, **session)

        self.accounts(dict(username=login["username"], role="reader"), path=ACCOUNTS + "/" + key, method="PUT")
        self.call("remote", path, 401, **session)
        headers, body = self.call("remote", "/api/login", 200, dict(login, role="editor"))
        self.assertFalse(json.loads(body)["canEdit"])
        self.allow_lan()
        for mode, auth in (("lan", {}), ("remote", {"Cookie": headers["Set-Cookie"].split(";")[0]})):
            for url in ("/api/session", "/api/version"):
                _, body = self.call(mode, url, 200, **auth)
                self.assertFalse(json.loads(body)["canEdit"])
            self.call(mode, ACCOUNTS, 403, **auth)
            _, body = self.call(mode, path, 200, **auth)
            edit["revision"] = json.loads(body)["item"]["revision"]
            for method, url, payload in (("POST", "/api/items", edit), ("PUT", path, edit),
                                         ("PATCH", path, dict(starred=False))):
                _, body = self.call(mode, url, 403, payload, method=method, **auth)
                self.assertEqual(json.loads(body)["code"], "read_only")

    def test_attachment_download_and_allowlist(self):
        def upload(name, data):
            return dict(name=name, data=base64.b64encode(data).decode())

        files = {"文 档.pdf": (b"%PDF-1.7\n", "application/pdf", "attachment"),
                 "image.png": (b"\x89PNG\r\n\x1a\n", "image/png", "inline")}
        _, body = self.call("local", "/api/items", 201,
                            dict(files=[upload(name, data) for name, (data, _, _) in files.items()]))
        item = json.loads(body)["item"]
        self.assertEqual({f["name"] for f in item["files"]}, set(files))
        for file in item["files"]:
            data, mime, disposition = files[file["name"]]
            h, content = self.call("local", file["url"], 200)
            self.assertEqual(content, data)
            self.assertEqual(h["Content-Type"], mime)
            self.assertEqual(h["Content-Disposition"], f"{disposition}; filename*=UTF-8''{quote(file['name'])}")
            self.assertIn("sandbox", ";".join(h.get_all("Content-Security-Policy")))
        folder = self.servers["local"].app.library.folder(item["id"]) / "附件"
        for name, data in (("fake.pdf", b"<html>"), ("text.html", b"%PDF-1.7"), ("fake.webp", b"RIFF")):
            self.call("local", "/api/items", 400, dict(files=[upload(name, data)]))
            (folder / name).write_bytes(data)
            self.call("local", f"/attachments/{item['id']}/{name}", 404)
        _, body = self.call("local", "/api/items/" + item["id"], 200)
        self.assertEqual(json.loads(body)["item"]["files"], item["files"])

    def test_low_space_is_reported_only_to_authorized_writers(self):
        self.allow_lan()
        with patch("disk_guard.require", side_effect=disk_guard.InsufficientSpace):
            self.call("lan", "/api/items", 403, dict(note="blocked"))
            _, body = self.call("local", "/api/items", 507, dict(note="blocked"))
            self.assertIn("10%", json.loads(body)["error"])
            _, body = self.call("local", "/api/items", 200)
            self.assertEqual(json.loads(body)["items"], [])
