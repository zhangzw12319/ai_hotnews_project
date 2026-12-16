"""Regression tests for edits, disk reconciliation and backup recovery in temporary vaults."""
import base64
import tempfile
import unittest
import uuid
import zipfile
from pathlib import Path

import disk_guard
from library import Conflict, atomic_text
from server import Application


class LibraryIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent)
        self.addCleanup(disk_guard.retry_busy, self.temp.cleanup)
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

    def test_calendar_counts_match_filtered_pages_across_years(self):
        dates = ["2024-02-29T23:58:00-07:00", "2024-02-29T00:01:00+08:00",
                 "2024-03-01T00:01:00+08:00", "2025-01-01T00:01:00+08:00"]
        for created in dates:
            ident = uuid.uuid4().hex
            self.notes.insert({"id": ident, "title": "测试分享", "url": "", "note": "",
                               "source": "项目网页", "type": "朋友圈分享", "created": created}, [])
            self.catalog.update(ident)
        filters = {"source": "项目网页", "type": "朋友圈分享", "q": "测试分享"}
        archive = self.catalog.archive(filters)
        self.assertEqual(archive["months"], [{"month": "2025-01", "count": 1},
                                             {"month": "2024-03", "count": 1},
                                             {"month": "2024-02", "count": 2}])
        for row in archive["days"]:
            selected = self.catalog.list({**filters, "day": row["day"], "pageSize": "1"})
            self.assertEqual(selected["total"], row["count"])
            self.assertTrue(selected["items"][0]["created"].startswith(row["day"]))
        self.assertEqual(self.catalog.list({**filters, "year": "2024"})["total"], 3)
        self.assertEqual(self.catalog.list({**filters, "month": "2024-02"})["total"], 2)
        self.assertEqual(self.catalog.list({**filters, "day": "2024-03-02"})["total"], 0)
        with self.assertRaises(ValueError):
            self.catalog.list({"day": "2025-02-29"})

    def test_explicit_source_and_kind_survive_editing_and_automatic_classification(self):
        ident = self.notes.create({"url": "https://arxiv.org/abs/1706.03762",
                                   "type": "朋友圈分享", "source": "读书小组"})
        before = self.notes.detail(ident)
        self.assertEqual((before["type"], before["source"]), ("朋友圈分享", "读书小组"))
        self.notes.edit(ident, {"url": "https://example.com/project", "revision": before["revision"]})
        self.catalog.update(ident)
        self.assertEqual(self.catalog.list({"source": "读书小组", "type": "朋友圈分享"})["total"], 1)
        self.assertIn("读书小组", self.catalog.stats()["sources"])
        automatic = self.notes.create({"url": "https://x.com/example/status/123"})
        self.assertEqual(self.notes.detail(automatic)["type"], "X观点")
        for url, source in [("https://zhuanlan.zhihu.com/p/1", "知乎"),
                            ("https://mp.weixin.qq.com/s/1", "微信公众号"),
                            ("https://xhslink.com/a/1", "小红书")]:
            with self.subTest(source=source):
                self.assertEqual(self.notes.detail(self.notes.create({"url": url}))["source"], source)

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
