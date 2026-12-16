"""Only synthetic shared memory, installer input and temporary project-local files."""
import base64
from contextlib import nullcontext
import ctypes as ct
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import isolated
import tailnet_state as state


class IsolationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent, prefix=".tmp-isolation-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    @patch("tailnet_state.time.monotonic", return_value=100)
    def test_only_fresh_intact_snapshots(self, clock):
        data = b'{"ready":true}'
        digest = hashlib.sha256(data).digest()
        for stamp, size, checksum, expected in (
            (99, len(data), digest, {"ready": True}), (88, len(data), digest, {}),
            (101, len(data), digest, {}), (99, len(data), bytes(32), {}),
            (99, 0, digest, {}), (99, state.SIZE, digest, {}),
        ):
            buf = ct.create_string_buffer(state.HEADER.pack(stamp, size, checksum) + data, state.SIZE)
            with patch.object(state, "shared_page", return_value=nullcontext(ct.addressof(buf))):
                self.assertEqual(state.snapshot(), expected)
        with patch.object(state, "shared_page", side_effect=OSError("stopped")):
            self.assertEqual(state.snapshot(), {})

    def test_wrong_publisher_is_rejected_before_mapping(self):
        sid = "S-1-5-21-" + "1-" * 3
        (self.root / "active").write_text(f"{sid}4 {sid}5", encoding="ascii")
        kernel, adv = MagicMock(), MagicMock()
        kernel.OpenFileMappingW.return_value = 1
        buf = ct.create_string_buffer(state.SIZE)
        kernel.MapViewOfFile.return_value = ct.addressof(buf)
        adv.GetSecurityInfo.return_value = 0
        adv.EqualSid.return_value = False
        with patch.object(state, "PRIVATE", self.root), patch.object(
                ct, "WinDLL", create=True, side_effect=[kernel, adv]):
            self.assertEqual(state.snapshot(), {})
        adv.EqualSid.assert_called_once()
        kernel.MapViewOfFile.assert_not_called()

    @patch("isolated.check_permissions")
    @patch("settings._dpapi", side_effect=lambda data, **kw: data)
    @patch("sys.argv", ["isolated.py", "--prepare"])
    def test_prepare_migrates_roles_and_never_overwrites(self, dpapi, check):
        account = dict(username="example", salt="a" * 32, hash="b" * 128)
        for version in (1, 2, 3):
            role = "reader" if version == 3 else "editor"
            record = dict(account, role=role) if version == 3 else account
            fields = record if version == 1 else {"accounts": {"c" * 32: record}}
            payload = base64.b64encode(json.dumps(dict(version=version, **fields)).encode())
            folder = self.root / str(version)
            store = isolated.Settings(folder / "security.dat")
            with patch.object(isolated, "STATE", folder), patch("sys.stdin") as stdin:
                stdin.buffer = io.BytesIO(payload + b"\n" + base64.b64encode(b"{}"))
                self.assertEqual(isolated.main(), 0)
                saved = store.path.read_bytes()
                self.assertEqual(isolated.main(), 23)
                self.assertEqual(store.path.read_bytes(), saved)
                config = store.read()
                self.assertEqual(config["version"], 3)
                self.assertEqual(list(config["accounts"].values()), [dict(account, role=role)])
        check.assert_called_with(installing=True)
