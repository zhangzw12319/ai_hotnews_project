"""Exercise disk pressure without filling a drive or opening a personal vault."""
import base64
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

import disk_guard as guard
from catalog import Catalog
from library import Library, atomic_text, read_entry
from vault_backup import create_backup, restore_backup, verify_backup


MIB = 1024**2
TOTAL = 100 * MIB + 1
FLOOR = 10 * MIB + 1


def usage(available):
    free = FLOOR + 4 * guard.BLOCK + available
    return TOTAL, TOTAL - free, free


class GuardTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent)
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        mounted = patch("disk_guard.shutil.disk_usage", return_value=usage(40 * MIB))
        self.disk = mounted.start()
        self.addCleanup(mounted.stop)
        self.vault = self.root / "vault"
        self.notes = Library(self.vault)

    def test_round_up_and_refuse_unknown_or_missing_volume(self):
        self.disk.return_value = usage(10)
        self.assertEqual(guard.require(self.root, 10), 0)
        with self.assertRaisesRegex(guard.InsufficientSpace, "10%"):
            guard.require(self.root, 11)
        with self.assertRaises(guard.InsufficientSpace):
            guard.mkdir(self.root / "missing" / "child")
        self.assertFalse((self.root / "missing").exists())
        self.disk.side_effect = OSError()
        with self.assertRaises(guard.InsufficientSpace):
            guard.require(self.root)

    def test_low_volume_keeps_existing_vault_and_index_readable(self):
        item = self.notes.create({"title": "existing"})
        revision = self.notes.detail(item)["revision"]
        index = Catalog(self.vault, read_entry)
        index.sync()
        self.disk.return_value = (TOTAL, TOTAL - FLOOR, FLOOR)
        for action in (lambda: self.notes.create({"title": "new"}),
                       lambda: self.notes.edit(item, {"revision": revision, "note": "text"}),
                       lambda: self.notes.set_star(item, True),
                       lambda: index.update(item), index.sync, index.rebuild):
            with self.assertRaises(guard.InsufficientSpace):
                action()
        self.assertEqual(self.notes.detail(item)["revision"], revision)
        self.assertFalse(self.notes.detail(item)["starred"])
        self.assertFalse(list(self.vault.glob(".pending-*")))
        reopened = Catalog(self.vault, read_entry)
        self.assertEqual(reopened.list({})["items"][0]["title"], "existing")
        self.assertEqual(reopened.stats()["total"], 1)

    def test_attachment_plus_future_index_cost_checked_before_edit(self):
        item = self.notes.create({"title": "original"})
        revision = self.notes.detail(item)["revision"]
        pdf = base64.b64encode(b"%PDF-" + b"x" * MIB).decode()
        payload = {"revision": revision, "files": [{"name": "demo.pdf", "data": pdf}]}
        self.disk.return_value = usage(guard.index_reserve(self.vault) + MIB)
        with self.assertRaises(guard.InsufficientSpace):
            self.notes.edit(item, payload)
        self.assertFalse((self.notes.folder(item) / "附件").exists())
        self.assertEqual(self.notes.detail(item)["revision"], revision)

    def test_atomic_replacement_rechecks_before_publication(self):
        path = self.root / "settings.dat"
        atomic_text(path, "old")
        self.disk.side_effect = [usage(MIB), usage(-1)]
        with self.assertRaises(guard.InsufficientSpace):
            atomic_text(path, "new")
        self.assertEqual(path.read_text(), "old")
        self.assertFalse(list(self.root.glob(".pending-*")))

    @patch("disk_guard.sleep")
    def test_transient_windows_locks_have_a_bounded_retry(self, sleep):
        busy = PermissionError()
        busy.winerror = 32
        action = Mock(side_effect=[busy, "done"])
        self.assertEqual(guard.retry_busy(action), "done")
        sleep.assert_called_once()
        blocked = Mock(side_effect=busy)
        with self.assertRaises(PermissionError):
            guard.retry_busy(blocked)
        self.assertEqual(blocked.call_count, 5)

    def test_sqlite_page_limit_rolls_back_without_losing_original_files(self):
        index = Catalog(self.vault, read_entry)
        item = self.notes.create({"note": "文" * 60000})
        size = index.path.stat().st_size
        self.disk.return_value = usage(guard.journal(self.vault) + 4096)
        with self.assertRaises(guard.InsufficientSpace):
            index.update(item)
        self.assertEqual(index.stats()["total"], 0)
        self.assertLessEqual(index.path.stat().st_size, size + 4096)
        self.disk.return_value = usage(40 * MIB)
        index.sync()
        self.assertEqual(index.stats()["total"], 1)

    def test_backup_verify_and_restore_check_each_destination_before_extraction(self):
        backups = self.root / "backups"
        backups.mkdir()
        self.notes.create({"title": "retained"})
        (self.vault / "compressible").write_bytes(b"x" * (2 * MIB))
        self.disk.side_effect = lambda path: usage(MIB if path == backups else 40 * MIB)
        with self.assertRaises(guard.InsufficientSpace):
            create_backup(self.vault, backups)
        self.assertFalse(list(backups.iterdir()))
        self.disk.side_effect = None
        archive = backups / create_backup(self.vault, backups)["name"]
        self.assertLess(archive.stat().st_size, MIB)
        self.disk.side_effect = lambda path: usage(MIB if path.is_relative_to(backups) else 40 * MIB)
        with self.assertRaises(guard.InsufficientSpace):
            verify_backup(archive)
        self.assertEqual(list(backups.iterdir()), [archive])
        restores = self.root / "restores"
        restores.mkdir()
        self.disk.side_effect = lambda path: usage(MIB if path.is_relative_to(restores) else 40 * MIB)
        with self.assertRaises(guard.InsufficientSpace):
            restore_backup(archive, restores / "copy")
        self.assertFalse(list(restores.iterdir()))

    def test_simultaneous_writers_cannot_spend_the_same_free_bytes(self):
        barrier = threading.Barrier(2)
        self.disk.side_effect = lambda path: usage(MIB - sum(f.stat().st_size for f in path.iterdir()))

        def write(name):
            barrier.wait(timeout=5)
            try:
                atomic_text(self.vault / name, "x" * MIB)
                return True
            except guard.InsufficientSpace:
                return False

        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sum(pool.map(write, ["first", "second"])), 1)
        self.assertEqual(len(list(self.vault.iterdir())), 1)
