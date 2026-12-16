"""Synthetic peers and credentials only. Never touch the user's settings or network."""
import base64
import json
import os
import secrets
import tempfile
import unittest
from http.client import HTTPMessage
from pathlib import Path
from unittest.mock import patch

import disk_guard
import security
import settings
from library import BadRequest

HOST = "desktop.example.ts.net"
OWNER = "owner@example.invalid"
PHONE = "192.0.2.7"
TABLET = "192.0.2.8"


def headers():
    h = HTTPMessage()
    h["Host"] = HOST
    h["Tailscale-User-Login"] = OWNER
    h["X-Forwarded-Host"] = HOST
    h["X-Forwarded-For"] = PHONE
    h["X-Forwarded-Proto"] = "https"
    return h


class AccessTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent)
        self.addCleanup(disk_guard.retry_busy, directory.cleanup)
        self.path = Path(directory.name) / "security.dat"
        self.net = dict(host=HOST, login=OWNER, ready=True,
                        addresses={PHONE: "phone", TABLET: "tablet"})
        for mock in (patch("security.tailnet", return_value=self.net),
                     patch("security.network_policy.suggested_address", return_value=""),
                     patch("settings._dpapi", side_effect=lambda data, **kwargs: data)):
            mock.start()
            self.addCleanup(mock.stop)
        self.access = security.Access(settings.Settings(self.path))
        self.account = dict(username="sample", password="abcde" + secrets.token_urlsafe(24))

    def enable(self, *devices):
        account = self.access.change_account(self.account)["accounts"][0]
        self.access.update(dict(enabled=True, trustedDevices=list(devices) or ["phone"]))
        return account["id"]

    def test_password_and_enrollment(self):
        sample = "abcde" + secrets.token_urlsafe(100)
        for password in (sample[:14], "x" * 20, sample[:129]):
            with self.assertRaises(BadRequest):
                self.access.change_account(dict(self.account, password=password))
        with self.assertRaises(BadRequest):
            self.access.update(dict(enabled=True, trustedDevices=["phone"]))
        for size in (15, 128):
            self.access.change_account(dict(username=str(size), password=sample[:size]))
        self.assertNotIn(sample[:15].encode(), base64.b64decode(self.path.read_bytes()))
        self.assertFalse({"password", "salt", "hash"} & self.access.status().keys())
        for devices in ([], ["unknown"], ["phone", "unknown"], [None]):
            with self.assertRaises(BadRequest):
                self.access.update(dict(enabled=True, trustedDevices=devices))
        self.net["ready"] = False
        with self.assertRaises(BadRequest):
            self.access.update(dict(enabled=True, trustedDevices=["phone"]))
        self.assertIsNone(self.access.remote_peer(headers()))

    @patch("security.monotonic", return_value=10)
    def test_login_limit_and_device_bound_session(self, clock):
        self.enable("phone", "tablet")
        login = self.access.login
        self.assertEqual(login("unknown", self.account), (401, ""))
        for bad in (dict(self.account, username="other"), dict(self.account, password="wrong"),
                    {}, {}, {}):
            self.assertEqual(login("phone", bad), (401, ""))
        self.assertEqual(login("phone", self.account), (429, ""))
        self.assertEqual(login("tablet", self.account)[0], 200)
        clock.return_value += 300
        status, token = login("phone", self.account)
        self.assertEqual(status, 200)
        self.assertEqual(self.access.session_role("phone", token), "reader")
        self.assertIsNone(self.access.session_role("tablet", token))
        self.assertIsNone(self.access.session_role("phone", token + "x"))
        clock.return_value += security.LIFETIME
        self.assertIsNone(self.access.session_role("phone", token))

    def test_role_validation_and_persistence(self):
        change = self.access.change_account
        for role in ("admin", None, True, ["editor"]):
            with self.assertRaises(BadRequest):
                change(dict(self.account, role=role))
        key = self.enable()
        self.assertEqual(self.access.accounts()["accounts"][0]["role"], "reader")
        change(dict(username="editor", role="editor"), key)
        change(dict(username="renamed"), key)
        reloaded = security.Access(settings.Settings(self.path))
        self.assertEqual(reloaded.accounts()["accounts"][0]["role"], "editor")

    def test_limits_and_unique_names(self):
        change = self.access.change_account
        first = change(self.account)["accounts"][0]["id"]
        for name in (" ", "a" * 65, "bad\nname", " Sample ", "Ｓａｍｐｌｅ"):
            with self.assertRaises(BadRequest):
                change(dict(self.account, username=name))
        for i in range(4):
            change(dict(self.account, username=str(i)))
        saved = self.path.read_bytes()
        with self.assertRaisesRegex(BadRequest, "5"):
            change(dict(self.account, username="sixth"))
        with self.assertRaisesRegex(BadRequest, "已存在"):
            change(dict(username="1"), first)
        self.assertEqual(self.path.read_bytes(), saved)
        self.assertEqual(len(change(dict(username="改名"), first)["accounts"]), 5)
        change(None, first)
        self.assertEqual(len(change(self.account)["accounts"]), 5)

    def test_separate_sessions_shared_rate_limit_and_write_failure(self):
        key = self.enable("phone", "tablet")
        other = dict(username="other", password=secrets.token_urlsafe(24))
        self.access.change_account(other)
        login, role = self.access.login, self.access.session_role
        phone = login("phone", self.account)[1]
        tablet = login("tablet", self.account)[1]
        other_token = login("phone", other)[1]
        with patch.object(self.access.store, "write", side_effect=OSError):
            with self.assertRaises(OSError):
                self.access.change_account(None, key)
        self.assertTrue(role("phone", phone) and role("tablet", tablet))
        self.assertEqual(len(self.access.accounts()["accounts"]), 2)
        self.net["ready"] = False
        self.access.change_account(dict(username="renamed", role="editor"), key)
        self.assertFalse(role("phone", phone) or role("tablet", tablet))
        self.assertEqual(role("phone", other_token), "reader")
        self.assertEqual(login("phone", self.account)[0], 401)
        self.assertEqual(login("phone", other)[0], 200)
        for name in ("renamed", "other") * 2:
            self.assertEqual(login("phone", dict(username=name, password="wrong"))[0], 401)
        self.assertEqual(login("phone", other)[0], 429)

    def test_legacy_migration_and_last_account_removal(self):
        salt = secrets.token_hex(16)
        legacy = dict(version=1, username=self.account["username"], salt=salt,
                      hash=security.derive(self.account["password"], salt), host=HOST,
                      trustedDevices=["phone"], enabled=True, lanClients=[TABLET])
        original = base64.b64encode(json.dumps(legacy).encode())
        self.path.write_bytes(original)
        access = security.Access(settings.Settings(self.path))
        self.assertEqual(access.login("phone", self.account)[0], 200)
        key = access.accounts()["accounts"][0]["id"]
        self.assertEqual(self.path.read_bytes(), original)
        access.update(dict(enabled=True))
        stored = settings.Settings(self.path).read()
        self.assertEqual(stored["version"], 3)
        self.assertEqual(stored["accounts"][key]["role"], "editor")
        self.assertEqual(stored["lanClients"], [TABLET])
        for field in ("username", "salt", "hash"):
            self.assertNotIn(field, stored)
            self.assertEqual(stored["accounts"][key][field], legacy[field])
        # v2 had stable IDs and no roles. Its verifiers must still work.
        stored["version"] = 2
        del stored["accounts"][key]["role"]
        self.path.write_bytes(base64.b64encode(json.dumps(stored).encode()))
        access = security.Access(settings.Settings(self.path))
        _, token = access.login("phone", self.account)
        self.assertEqual(access.session_role("phone", token), "editor")
        access.change_account(None, key)
        access = security.Access(settings.Settings(self.path))
        self.assertEqual(access.accounts(), dict(accounts=[], enabled=False, configured=False))
        self.assertIsNone(access.remote_peer(headers()))
        self.assertFalse(access.change_account(self.account)["enabled"])

    def test_incomplete_or_replaced_settings_cannot_be_overwritten(self):
        record = dict(username="sample", salt="a" * 32, hash="b" * 128)
        for invalid in (dict(version=1, username="reader", salt="a" * 32),
                        dict(version=2, accounts={}, enabled=True), dict(version=3),
                        dict(version=3, accounts={"c" * 32: record}),
                        dict(version=3, accounts={"c" * 32: dict(record, role="admin")})):
            encoded = base64.b64encode(json.dumps(invalid).encode())
            self.path.write_bytes(encoded)
            for access in (self.access, security.Access(settings.Settings(self.path))):
                with self.assertRaises(BadRequest):
                    access.change_account(self.account)
            self.assertEqual(self.path.read_bytes(), encoded)

    def test_logout_and_revocation(self):
        self.enable()
        access = security.Access(settings.Settings(self.path))
        _, token = access.login("phone", self.account)
        self.assertEqual(access.session_role("phone", token, logout=True), "reader")
        self.assertIsNone(access.session_role("phone", token))
        _, token = access.login("phone", self.account)
        self.assertEqual(access.session_role("phone", token), "reader")
        access.update(dict(trustedDevices=["tablet"]))
        self.assertIsNone(access.session_role("phone", token))
        self.assertIsNone(access.remote_peer(headers()))
        access.update(dict(enabled=False, trustedDevices=["phone"]))
        self.assertIsNone(access.remote_peer(headers()))

    def test_headers_and_device_identity(self):
        self.enable()
        peer = self.access.remote_peer
        self.assertEqual(peer(headers()), "phone")
        for key, value in (("Tailscale-User-Login", "other@example.invalid"),
                           ("X-Forwarded-Proto", "http"), ("X-Forwarded-For", TABLET),
                           ("X-Forwarded-For", PHONE + ", " + TABLET)):
            with self.subTest(key=key, value=value):
                h = headers()
                h[key] = h[key]
                self.assertIsNone(peer(h))
                del h[key]
                self.assertIsNone(peer(h))
                h[key] = value
                self.assertIsNone(peer(h))
        h = headers()
        h["Tailscale-Funnel-Request"] = "1"
        self.assertIsNone(peer(h))
        for change in (dict(ready=False), dict(host="changed.example.ts.net"),
                       dict(addresses={PHONE: "tablet"})):
            with patch.dict(self.net, change):
                self.assertIsNone(peer(headers()))

    def test_stopped_publisher_blocks_the_next_remote_request(self):
        self.enable()
        snapshots = iter([self.net, {}])
        access = security.Access(settings.Settings(self.path), network=lambda: next(snapshots))
        self.assertEqual(access.remote_peer(headers()), "phone")
        self.assertIsNone(access.remote_peer(headers()))

    def test_changed_or_damaged_file_fails_closed(self):
        self.enable()
        self.path.unlink()
        self.assertIsNone(self.access.remote_peer(headers()))
        self.path.write_bytes(b"!corrupt!")
        self.assertIsNone(self.access.remote_peer(headers()))
        broken = security.Access(settings.Settings(self.path))
        self.assertIsNone(broken.remote_peer(headers()))
        with self.assertRaises(BadRequest):
            broken.update(dict(enabled=False))
        self.assertEqual(self.path.read_bytes(), b"!corrupt!")


class SettingsTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "nt", "requires Windows DPAPI")
    def test_windows_protected_round_trip(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent) as directory:
            path = Path(directory) / "private" / "security.dat"
            access = security.Access(settings.Settings(path))
            for _ in range(2):
                access.change_account(dict(username=secrets.token_hex(16), password=secrets.token_urlsafe(24)))
            encrypted = base64.b64decode(path.read_bytes())
            for record in access.config["accounts"].values():
                for value in record.values():
                    self.assertNotIn(value.encode(), encrypted)
            self.assertEqual(security.Access(settings.Settings(path)).accounts(), access.accounts())

    @patch("settings._tailscale")
    def test_serve_and_same_owner_peers(self, cli):
        me = dict(UserID=1, Online=True, DNSName=HOST + ".")
        phone = dict(me, ID="phone", DNSName="phone.example.ts.net.", TailscaleIPs=[PHONE])
        peers = dict(a=phone, b=dict(phone, ID="guest", UserID=2, TailscaleIPs=[TABLET]),
                     c=dict(phone, ID="old", Expired=True, TailscaleIPs=[TABLET]))
        status = dict(Self=me, User={"1": dict(LoginName=OWNER)}, BackendState="Running", Peer=peers)
        target = f"http://127.0.0.1:{settings.REMOTE_PORT}"
        serve = dict(Web={HOST + ":443": {"Handlers": {"/": {"Proxy": target}}}},
                     TCP={"443": {"HTTPS": True}})
        cli.side_effect = [status, serve]
        net = settings.tailnet()
        self.assertTrue(net["ready"])
        self.assertEqual(net["host"], HOST)
        self.assertEqual(net["addresses"], {PHONE: "phone"})
        for change in (dict(AllowFunnel={HOST + ":443": True}), dict(TCP={}), dict(Web={}),
                       dict(Web={HOST + ":443": {"Handlers": {"/": {"Proxy": target + "/other"}}}})):
            cli.side_effect = [status, dict(serve, **change)]
            self.assertFalse(settings.tailnet().get("ready"))
        for bad in ({}, dict(status, BackendState="Stopped"), OSError()):
            cli.side_effect = [bad]
            self.assertEqual(settings.tailnet(), {})
