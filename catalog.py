"""Rebuildable SQLite index for a Markdown vault. The source files own the data."""

import json
import re
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import date
from pathlib import Path

import disk_guard
from library import check_path


ENTRY_ID = re.compile(r"(?:[a-f0-9]{32}|demo-[a-zA-Z0-9_.-]+)\Z")

SCHEMA = """
CREATE TABLE IF NOT EXISTS entry (
    id TEXT PRIMARY KEY,
    signature TEXT NOT NULL,
    title TEXT NOT NULL,
    kind TEXT NOT NULL,
    created TEXT NOT NULL,
    default_star INTEGER NOT NULL,
    starred INTEGER NOT NULL,
    featured INTEGER NOT NULL,
    search_text TEXT NOT NULL,
    card TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS tag (
    entry_id TEXT NOT NULL REFERENCES entry(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    PRIMARY KEY(entry_id, name)
);
CREATE TABLE IF NOT EXISTS catalog_state (id INTEGER PRIMARY KEY CHECK (id = 1), version TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS recent_entries ON entry(created DESC, id DESC);
CREATE INDEX IF NOT EXISTS starred_entries ON entry(starred, created DESC, id DESC);
CREATE INDEX IF NOT EXISTS typed_entries ON entry(kind, created DESC, id DESC);
CREATE INDEX IF NOT EXISTS sourced_entries ON entry(json_extract(card, '$.source'), created DESC);
CREATE INDEX IF NOT EXISTS tagged_entries ON tag(name, entry_id);
"""


def _stamp(path):
    try:
        stat = path.stat()
    except FileNotFoundError:
        return "-"
    return f"{stat.st_mtime_ns}:{stat.st_size}:{stat.st_ino}"


def _card(row):
    card = json.loads(row["card"])
    card["starred"] = bool(row["starred"])
    return card


class Catalog:
    def __init__(self, vault, read_entry):
        self.vault = Path(vault).resolve()
        disk_guard.mkdir(self.vault)
        self.path = self.vault / disk_guard.INDEX
        self.read_entry = read_entry
        try:
            self._initialize()
        except disk_guard.InsufficientSpace as error:
            # An existing index can still serve searches without initialization.
            try:
                self.revision()
            except sqlite3.DatabaseError:
                raise error from None
        except sqlite3.DatabaseError as error:
            if getattr(error, "sqlite_errorcode", None) not in (sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB):
                raise
            # Keep the broken cache for inspection and let the next sync refill the new one.
            with disk_guard.WRITES:
                disk_guard.require(self.vault, disk_guard.BLOCK)
                self.path.rename(self.vault / f".index-damaged-{uuid.uuid4().hex}.sqlite3")
                self._initialize()

    @contextmanager
    def _connection(self, write=False):
        # SQLite creates sidecars beside the database. Keep them on the same
        # checked volume even if a local file manager added a junction/link.
        for suffix in ("", "-journal", "-wal", "-shm"):
            check_path(self.vault, self.vault / (disk_guard.INDEX + suffix))
        if write:
            extra = disk_guard.require(self.vault, disk_guard.journal(self.vault))
        db = sqlite3.connect(self.path if write else self.path.as_uri() + "?mode=ro",
                             uri=not write, timeout=30)
        try:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA temp_store=MEMORY")
            if write:
                # Budget one rollback record per original page. Avoid spilling
                # dirty pages or sort files to the Windows system volume.
                db.execute("PRAGMA cache_spill=OFF")
                page = db.execute("PRAGMA page_size").fetchone()[0]
                before = db.execute("PRAGMA page_count").fetchone()[0]
                limit = before + extra // page
                if not limit:
                    raise disk_guard.InsufficientSpace()
                db.execute(f"PRAGMA max_page_count={min(limit, 4294967294)}")
            with db:
                yield db
                if write:
                    count = db.execute("PRAGMA page_count").fetchone()[0]
                    disk_guard.require(self.vault, max(0, count - before) * page)
        except sqlite3.DatabaseError as error:
            if getattr(error, "sqlite_errorcode", None) == sqlite3.SQLITE_FULL:
                raise disk_guard.InsufficientSpace() from None
            raise
        finally:
            db.close()

    @disk_guard.writing
    def _initialize(self):
        with self._connection(write=True) as db:
            db.execute("BEGIN IMMEDIATE")
            legacy = any(row["name"] == "deleted_at" for row in db.execute("PRAGMA table_info(entry)"))
            if legacy:
                # These tables are derived from files. Rebuild in the same transaction as the schema switch.
                db.execute("DROP TABLE IF EXISTS tag")
                db.execute("DROP TABLE entry")
            for statement in SCHEMA.strip().rstrip(";").split(";"):
                db.execute(statement)
            db.execute("INSERT OR IGNORE INTO catalog_state VALUES (1, ?)", (uuid.uuid4().hex,))
            if legacy:
                stars = self._stars()
                for folder in self._entries():
                    self._index(db, folder, None, stars)
                self._advance(db)

    @staticmethod
    def _advance(db):
        db.execute("UPDATE catalog_state SET version=? WHERE id=1", (uuid.uuid4().hex,))

    def revision(self):
        with self._connection() as db:
            return db.execute("SELECT version FROM catalog_state WHERE id=1").fetchone()[0]

    def _stars(self):
        try:
            return json.loads(check_path(self.vault, self.vault / ".stars.json").read_text("utf-8"))
        except FileNotFoundError:
            return {}

    def _entries(self):
        for folder in self.vault.iterdir():
            if ENTRY_ID.fullmatch(folder.name) and self._has_note(folder):
                yield folder

    @staticmethod
    def _has_note(folder):
        return folder.resolve() == folder and (folder / "收藏.md").is_file()

    def _index(self, db, folder, prior, stars):
        """Check cheap filesystem stamps before opening the Markdown or enumerating attachments."""
        identifier = folder.name
        signature = "|".join((_stamp(folder / "收藏.md"), _stamp(folder / "附件")))
        if prior and prior["signature"] == signature:
            starred = bool(stars.get(identifier, prior["default_star"]))
            if starred == prior["starred"]:
                return False
            db.execute("UPDATE entry SET starred=? WHERE id=?", (starred, identifier))
            return True

        item = self.read_entry(folder)
        tags = list(dict.fromkeys(str(tag) for tag in item.get("tags", []) if tag))
        card = {key: item.get(key, "") for key in
                ("id", "title", "url", "summary", "source", "type", "created", "cover", "revision")}
        card.update(id=identifier, tags=tags, featured=bool(item.get("featured")))
        search_text = "\n".join([card["title"], card["url"], card["summary"], card["source"],
                                 card["type"], item.get("note", ""), *tags]).casefold()
        default_star = bool(item.get("starred"))
        db.execute("DELETE FROM entry WHERE id=?", (identifier,))
        db.execute("""INSERT INTO entry
            (id, signature, title, kind, created, default_star, starred, featured, search_text, card)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (identifier, signature, card["title"], card["type"], card["created"],
             default_star, bool(stars.get(identifier, default_star)), card["featured"], search_text,
             json.dumps(card, ensure_ascii=False)))
        db.executemany("INSERT INTO tag(entry_id, name) VALUES (?, ?)", [(identifier, tag) for tag in tags])
        return True

    @disk_guard.writing
    def _sync(self, rebuild):
        with self._connection(write=True) as db:
            db.execute("BEGIN IMMEDIATE")
            if rebuild:
                db.execute("DELETE FROM entry")
            indexed = {row["id"]: row for row in db.execute(
                "SELECT id, signature, default_star, starred FROM entry")}
            stars = self._stars()
            changed = rebuild
            for folder in self._entries():
                prior = indexed.pop(folder.name, None)
                if self._index(db, folder, prior, stars):
                    changed = True
            if indexed:
                db.executemany("DELETE FROM entry WHERE id=?", [(identifier,) for identifier in indexed])
                changed = True
            if changed:
                self._advance(db)

    def sync(self):
        self._sync(False)

    def rebuild(self):
        self._sync(True)

    @disk_guard.writing
    def update(self, identifier):
        """Reflect one completed file mutation; delete the cached row when the original is gone."""
        if not ENTRY_ID.fullmatch(identifier):
            raise ValueError("无效的条目编号")
        with self._connection(write=True) as db:
            db.execute("BEGIN IMMEDIATE")
            prior = db.execute("SELECT signature, default_star, starred FROM entry WHERE id=?",
                               (identifier,)).fetchone()
            folder = self.vault / identifier
            if self._has_note(folder):
                if self._index(db, folder, prior, self._stars()):
                    self._advance(db)
                return
            if prior:
                db.execute("DELETE FROM entry WHERE id=?", (identifier,))
                self._advance(db)

    @staticmethod
    def _filters(params):
        scope = params.get("scope", "active")
        if scope not in {"active", "stars"}:
            raise ValueError("无效的收藏范围")
        conditions = []
        args = []
        if scope == "stars":
            conditions.append("starred = 1")
        if params.get("type") and params["type"] != "全部":
            conditions.append("kind = ?")
            args.append(params["type"])
        if params.get("topic"):
            conditions.append("id IN (SELECT entry_id FROM tag WHERE name = ?)")
            args.append(params["topic"])
        if params.get("source"):
            conditions.append("json_extract(card, '$.source') = ?")
            args.append(params["source"])
        for key, suffix in (("year", "-01-01"), ("month", "-01"), ("day", "")):
            prefix = params.get(key)
            if not prefix:
                continue
            normalized = prefix + suffix
            try:
                valid = date.fromisoformat(normalized).isoformat() == normalized
            except ValueError:
                valid = False
            if not valid:
                raise ValueError("收藏日期格式无效")
            # ISO prefixes use the saved calendar date, retaining the note's local timezone.
            conditions.append("created >= ? AND created < ?")
            args.extend([prefix, prefix + "\uffff"])
        if params.get("q", "").strip():
            conditions.append("instr(search_text, ?) > 0")
            args.append(params["q"].strip().casefold())
        return (" WHERE " + " AND ".join(conditions) if conditions else ""), args

    def archive(self, params):
        where, args = self._filters(params)
        with self._connection() as db:
            rows = db.execute("SELECT substr(created, 1, 10) AS day, COUNT(*) AS count FROM entry"
                              + where + " GROUP BY day ORDER BY day DESC", args)
            days, months = [], {}
            for row in rows:
                try:
                    day = date.fromisoformat(row["day"]).isoformat()
                except (ValueError, TypeError):
                    continue
                days.append({"day": day, "count": row["count"]})
                month = day[:7]
                months[month] = months.get(month, 0) + row["count"]
        return {"days": days, "months": [{"month": m, "count": n} for m, n in months.items()]}

    def list(self, params):
        where, args = self._filters(params)
        try:
            page = max(1, int(params.get("page", 1)))
            size = min(100, max(1, int(params.get("pageSize", 30))))
        except (TypeError, ValueError):
            raise ValueError("页码和每页条数需要使用整数") from None
        with self._connection() as db:
            db.execute("BEGIN")
            total = db.execute("SELECT COUNT(*) FROM entry" + where, args).fetchone()[0]
            page = min(page, max(1, (total + size - 1) // size))
            rows = db.execute("SELECT card, starred FROM entry" + where +
                              " ORDER BY created DESC, id DESC LIMIT ? OFFSET ?", (*args, size, (page - 1) * size))
            return {"items": [_card(row) for row in rows], "total": total, "page": page, "pageSize": size}

    def stats(self):
        with self._connection() as db:
            db.execute("BEGIN")
            total = db.execute("SELECT COUNT(*) FROM entry").fetchone()[0]
            types = [row[0] for row in db.execute("SELECT DISTINCT kind FROM entry ORDER BY kind")]
            sources = [row[0] for row in db.execute("SELECT DISTINCT json_extract(card, '$.source') AS source "
                                                     "FROM entry WHERE source <> '' ORDER BY source")]
            topics = [dict(row) for row in db.execute("""
                SELECT name, count, title AS latestTitle FROM (
                    SELECT t.name, e.title, COUNT(*) OVER (PARTITION BY t.name) AS count,
                        ROW_NUMBER() OVER (PARTITION BY t.name ORDER BY e.created DESC, e.id DESC) AS rank
                    FROM tag t JOIN entry e ON e.id=t.entry_id
                ) WHERE rank=1 ORDER BY count DESC, name""")]
            featured = [_card(row) for row in db.execute("""SELECT card, starred FROM entry
                WHERE featured=1 ORDER BY created DESC, id DESC LIMIT 3""")]
            revision = db.execute("SELECT version FROM catalog_state WHERE id=1").fetchone()[0]
            return {"total": total, "types": types, "sources": sources, "topics": topics, "featured": featured,
                    "revision": revision}
