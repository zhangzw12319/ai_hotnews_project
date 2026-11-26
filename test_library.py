"""Regression tests for edits, disk reconciliation and backup recovery in temporary vaults."""
import base64
import tempfile
import unittest
import zipfile
from pathlib import Path

from library import Conflict, atomic_text
from server import Application


class LibraryIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.app = Application(self.root / "vault")
        self.notes = self.app.library
        self.catalog = self.app.catalog

    def capture(self, title):
        attachment = base64.b64encode(b"%PDF-1.7 sample").decode()
        identifier = self.notes.create({"title": title, "tags": ["测试主题"],
            "note": "最初的备注", "files": [{"name": "资料.pdf", "data": attachment}]})
        self.catalog.update(identifier)
        return identifier

    def test_edits_and_external_removal(self):
        ident = self.capture("第一版")
        original = self.notes.detail(ident)
        self.notes.edit(ident, {"title": "第二版", "note": "第二次", "revision": original["revision"]})
        edited = self.notes.detail(ident)
        with self.assertRaises(Conflict):
            self.notes.edit(ident, {"title": "过时版本", "revision": original["revision"]})
        self.notes.edit(ident, {"title": "第三版", "revision": edited["revision"]})
        self.notes.set_star(ident, True)
        self.catalog.update(ident)
        self.assertEqual(self.catalog.list({"scope": "stars", "q": "第三版"})["total"], 1)
        # An external local tool moves the source out of the vault.
        self.notes.folder(ident).rename(self.root / "removed-externally")
        self.catalog.sync()
        self.assertEqual(self.catalog.list({"q": "第三版"})["total"], 0)
        self.assertEqual((self.root / "removed-externally" / "附件" / "资料.pdf").read_bytes(), b"%PDF-1.7 sample")

    def test_paging_and_obsidian_edits(self):
        ids = {self.capture(f"分页验证 {i}") for i in range(5)}
        params = {"q": "分页验证", "pageSize": "2"}
        pages = [self.catalog.list({**params, "page": str(page)}) for page in (1, 2, 3)]
        self.assertEqual([len(page["items"]) for page in pages], [2, 2, 1])
        self.assertEqual({i["id"] for page in pages for i in page["items"]}, ids)
        ident = next(iter(ids))
        md = self.notes.folder(ident) / "收藏.md"
        atomic_text(md, md.read_text("utf8").replace("最初的备注", "Obsidian 外部编辑"))
        self.catalog.sync()
        self.assertEqual(self.catalog.list({"q": "Obsidian 外部编辑"})["total"], 1)

    def test_backup_recovers_active_files_and_preserves_legacy_archive(self):
        ident = self.capture("备份验证")
        self.notes.set_star(ident, True)
        self.catalog.update(ident)
        # Model an older archive. No website operation may purge these original files.
        old_id = self.capture("历史文件")
        old_entry = self.notes.vault / ".trash" / old_id
        old_entry.parent.mkdir()
        self.notes.folder(old_id).rename(old_entry)
        (old_entry / ".deleted.json").write_text('{"deletedAt":"2020-01-01T00:00:00+00:00"}', "utf8")
        self.catalog.sync()
        backup = self.app.manage("POST", "/api/backups")
        route = "/api/backups/" + backup["name"]
        verified = self.app.manage("POST", route + "/verify")
        self.assertEqual(verified["items"], self.catalog.stats()["total"])
        recovered = Path(self.app.manage("POST", route + "/restore")["path"])
        fresh = Application(recovered)
        self.assertEqual(fresh.catalog.list({"q": "历史文件"})["total"], 0)
        self.assertTrue(fresh.library.detail(ident)["starred"])
        self.assertEqual((fresh.library.folder(ident) / "附件" / "资料.pdf").read_bytes(), b"%PDF-1.7 sample")
        legacy = recovered / ".trash" / old_id
        self.assertEqual((legacy / "收藏.md").read_bytes(), (old_entry / "收藏.md").read_bytes())
        self.assertEqual((legacy / "附件" / "资料.pdf").read_bytes(), b"%PDF-1.7 sample")
        self.assertEqual(self.notes.detail(ident)["title"], "备份验证")
        archive = self.app.backups / backup["name"]
        with zipfile.ZipFile(archive, "a") as damaged:
            damaged.writestr("unexpected.txt", "tamper")
        with self.assertRaises(ValueError):
            self.app.manage("POST", route + "/verify")


if __name__ == "__main__":
    unittest.main()
