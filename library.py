"""Read and edit canonical Markdown notes and their original attachments."""
import base64
import hashlib
import json
import os
import re
import tempfile
import uuid
from datetime import datetime
from pathlib import Path
from urllib.parse import quote, urlsplit

import disk_guard

SAMPLES = Path(__file__).with_name("sample-items.json")
ITEM_ID = r"(?:[0-9a-f]{32}|demo-[a-z0-9]+(?:-[a-z0-9]+)*)"
MAX_FILES = 8
MAX_BYTES = 16 * 1024 * 1024
MAX_REQUEST = (MAX_BYTES * 4 // 3) + 256 * 1024



class BadRequest(ValueError):
    pass


def source_info(url):
    address = urlsplit(url)
    domain = (address.hostname or "").lower()
    path = address.path.lower().rstrip("/")
    platforms = [
        ("arxiv.org", "arXiv", "论文"),
        ("bilibili.com", "哔哩哔哩", "视频"), ("b23.tv", "哔哩哔哩", "视频"),
        ("xiaohongshu.com", "小红书", "文章"), ("xhslink.com", "小红书", "文章"),
        ("x.com", "X", "X观点"), ("twitter.com", "X", "X观点"),
        ("mp.weixin.qq.com", "微信公众号", "文章"), ("zsxq.com", "知识星球", "文章"),
        ("zhihu.com", "知乎", "文章"), ("huggingface.co", "Hugging Face", "项目"),
        ("github.com", "GitHub", "项目"),
    ]
    for host, source, kind in platforms:
        if domain == host or domain.endswith("." + host):
            return source, kind
    if domain in {"openai.com", "www.anthropic.com", "anthropic.com", "deepmind.google"} and path.startswith(
            ("/blog/", "/research/", "/engineering/", "/index/", "/news/")):
        return "公司博客", "文章"
    if domain == "blog.google":
        return "公司博客", "文章"
    if domain in {"karpathy.github.io", "lilianweng.github.io"}:
        return "个人博客", "文章"
    if domain and ("/projects/" in path or "/project/" in path):
        return "项目网页", "项目"
    return (domain.removeprefix("www.") or "我的摘录"), "文章"


def text_field(payload, name, limit):
    value = payload.get(name, "")
    if not isinstance(value, str) or len(value) > limit:
        raise BadRequest("文字格式无效或超过长度限制")
    return value.strip()


def attachment_type(original, header):
    """Use the same allowlist for new uploads and files added directly to the vault."""
    name = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", original).strip(" .")
    reserved = re.fullmatch(r"(?:con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])(?:\..*)?", name, re.I)
    if not name or name != original or reserved or len(name) > 190:
        raise BadRequest("请使用有效的附件文件名")
    suffix = Path(name).suffix.lower()
    formats = {
        ".pdf": ("application/pdf", (b"%PDF-",)),
        ".jpg": ("image/jpeg", (b"\xff\xd8\xff",)),
        ".png": ("image/png", (b"\x89PNG\r\n\x1a\n",)),
        ".gif": ("image/gif", (b"GIF87a", b"GIF89a")),
        ".webp": ("image/webp", (b"RIFF",)),
    }
    mime, signatures = formats.get(".jpg" if suffix == ".jpeg" else suffix, ("", ()))
    if not header.startswith(signatures) or (suffix == ".webp" and header[8:12] != b"WEBP"):
        raise BadRequest("请选择有效的 PNG、JPEG、GIF、WebP 图片或 PDF")
    return mime


def clean_file(upload):
    if not isinstance(upload, dict):
        raise BadRequest("附件格式无效")
    name = text_field(upload, "name", 255)
    encoded = upload.get("data")
    if not isinstance(encoded, str):
        raise BadRequest("附件内容无效")
    if encoded.startswith("data:"):
        encoded = encoded.partition(",")[2]
    try:
        data = base64.b64decode(encoded, validate=True)
    except ValueError:
        raise BadRequest("附件编码无效") from None
    attachment_type(name, data[:12])
    return name, data


class Conflict(ValueError):
    """An edit would overwrite a newer version of the note."""


@disk_guard.writing
def atomic_text(path, value, *, reserve=0):
    # The replacement and its predecessor coexist until os.replace succeeds.
    disk_guard.require(path.parent, disk_guard.allocated(len(value.encode("utf-8"))) + reserve)
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=".pending-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(value)
            stream.flush()
            os.fsync(stream.fileno())
        disk_guard.require(path.parent, reserve)
        disk_guard.retry_busy(os.replace, name, path)
    finally:
        disk_guard.retry_busy(Path(name).unlink, missing_ok=True)


def check_path(root, path):
    """Only manipulate real paths under our vault, including on Windows junctions."""
    root = root.absolute()
    path = path.absolute()
    if not path.is_relative_to(root) or path.resolve() != root.resolve() / path.relative_to(root):
        raise BadRequest("资料路径超出本地资料库")
    return path


def split_note(raw):
    if raw.startswith("---\n"):
        header, separator, body = raw[4:].partition("\n---\n")
        if separator:
            return header, body
    return "", raw


def properties(header):
    meta = {}
    key = ""
    for line in header.splitlines():
        if key == "tags" and line.lstrip().startswith("- "):
            meta["tags"].append(line.lstrip()[2:].strip().strip('"'))
            continue
        key, sep, value = line.partition(":")
        if not sep:
            continue
        try:
            meta[key] = json.loads(value)
        except ValueError:
            meta[key] = value.strip()
        if key == "tags" and not isinstance(meta[key], list):
            meta[key] = [meta[key]] if meta[key] else []
    return meta


def read_entry(folder):
    path = check_path(folder, folder / "收藏.md")
    raw_bytes = path.read_bytes()
    header, body = split_note(raw_bytes.decode("utf-8-sig").replace("\r\n", "\n"))
    meta = properties(header)
    note = body.partition("\n## 我的摘录\n")[2].strip()
    title = next((line[2:] for line in body.splitlines() if line.startswith("# ")), folder.name)
    revision = hashlib.sha256(raw_bytes)
    files = []
    attachments = check_path(folder, folder / "附件")
    if attachments.is_dir():
        for path in sorted(attachments.iterdir()):
            check_path(folder, path)
            if path.is_file():
                info = path.stat()
                if info.st_nlink != 1:
                    continue
                try:
                    with path.open("rb") as stream:
                        attachment_type(path.name, stream.read(12))
                except BadRequest:
                    continue
                revision.update(f"\0{path.name}\0{info.st_size}\0{info.st_mtime_ns}".encode())
                files.append({"name": path.name, "url": f"/attachments/{folder.name}/{quote(path.name)}"})
    return {
        "id": folder.name, "title": title, "url": meta.get("url", ""), "note": note,
        "summary": meta.get("summary", note[:180]), "source": meta.get("source", "我的摘录"),
        "type": meta.get("type", "文章"), "tags": meta.get("tags", []),
        "created": meta.get("created", ""), "files": files, "revision": revision.hexdigest(),
        "starred": meta.get("starred", False), "featured": meta.get("featured", False),
        "cover": meta.get("cover", ""),
    }


def validated(payload, existing=None):
    merged = {**(existing or {}), **payload}
    url = text_field(merged, "url", 8192)
    if url:
        parts = urlsplit(url)
        if parts.scheme not in {"http", "https"} or not parts.hostname or re.search(r"\s", url):
            raise BadRequest("请输入完整的 HTTP 或 HTTPS 链接")
    title = " ".join(text_field(merged, "title", 500).splitlines())
    note = text_field(merged, "note", 60000)
    summary = text_field(merged, "summary", 20000)
    tags = merged.get("tags", [])
    if not isinstance(tags, list) or len(tags) > 100 or any(
            not isinstance(tag, str) or len(tag) > 100 or "\n" in tag for tag in tags):
        raise BadRequest("主题格式无效")
    tags = list(dict.fromkeys(t.strip() for t in tags if t.strip()))
    uploads = payload.get("files", [])
    if not isinstance(uploads, list) or len(uploads) > MAX_FILES:
        raise BadRequest("一次最多保存 8 个附件")
    files = [clean_file(upload) for upload in uploads]
    if sum(len(data) for _, data in files) > MAX_BYTES:
        raise BadRequest("本次上传的附件总大小不能超过 16 MB")
    if not (title or url or note or summary or files or (existing and existing["files"])):
        raise BadRequest("请添加链接、文字或附件")
    auto_source, auto_kind = source_info(url)
    previous_defaults = dict(zip(("source", "type"), source_info(existing["url"]))) if existing else {}

    def classification(field, inferred, limit):
        if field not in payload and existing:
            if existing["url"] == url or existing[field] != previous_defaults[field]:
                return existing[field]
            return inferred
        value = text_field(payload, field, limit)
        if any(char in value for char in "\r\n\t"):
            raise BadRequest("来源和类型应分别填写在一行")
        return value or inferred

    source = classification("source", auto_source, 240)
    kind = classification("type", auto_kind, 100)
    title = title or (note.splitlines()[0][:60] if note else "") or (files[0][0] if files else source)
    return {"title": title, "url": url, "note": note, "summary": summary or note[:180],
            "tags": tags, "source": source, "type": kind}, files


def replace_properties(header, fields):
    # Retain unowned frontmatter verbatim, including multi-line Obsidian properties.
    blocks = re.split(r"(?m)(?=^[^\s:#-][^:\n]*:)", header.strip("\n"))
    kept = [block.rstrip("\n") for block in blocks if block and block.partition(":")[0] not in fields]
    kept.extend(f"{key}: {json.dumps(value, ensure_ascii=False)}" for key, value in fields.items())
    return "\n".join(kept)


@disk_guard.writing
def write_note(folder, entry, uploads, initial=False, *, vault=None):
    path = check_path(folder, folder / "收藏.md")
    header, body = ("", "") if initial else split_note(path.read_text(encoding="utf-8-sig"))
    intro = body.partition("\n## 我的摘录\n")[0]
    heading = f"# {entry['title']}"
    if re.search(r"(?m)^# .*$", intro):
        intro = re.sub(r"(?m)^# .*$", lambda _: heading, intro, count=1)
    else:
        intro = f"\n{heading}\n\n" + intro
    link = "[原始链接](<" + entry["url"].replace(">", "%3E") + ">)" if entry["url"] else ""
    if re.search(r"(?m)^\[原始链接\]\(.*\)$", intro):
        intro = re.sub(r"(?m)^\[原始链接\]\(.*\)$", lambda _: link, intro, count=1)
    elif link:
        intro = intro.rstrip() + "\n\n" + link + "\n"
    fields = {k: v for k, v in entry.items() if k not in {"title","note","files","revision"}}
    header = replace_properties(header, fields)
    reserve = disk_guard.index_reserve(vault or folder.parent, len((header + entry["note"]).encode()))
    # Allow for Markdown, attachment links, a directory and every uploaded file.
    text_size = len((header + intro + entry["note"]).encode()) + 4096 * len(uploads) + 128
    files_size = sum(disk_guard.allocated(len(data)) for _, data in uploads)
    disk_guard.require(folder, reserve + files_size + disk_guard.allocated(text_size) + disk_guard.BLOCK)
    added = []
    try:
        if uploads:
            attachments = check_path(folder, folder / "附件")
            disk_guard.mkdir(attachments)
            links = []
            for name, data in uploads:
                dest = attachments / name
                number = 2
                while dest.exists():
                    dest = attachments / f"{Path(name).stem} ({number}){Path(name).suffix}"
                    number += 1
                attachment_type(dest.name, data[:12])
                disk_guard.require(attachments, reserve + disk_guard.allocated(len(data)))
                with dest.open("xb") as out:
                    added.append(dest)
                    out.write(data)
                label = dest.name.replace("[", r"\[").replace("]", r"\]")
                links.append(f"- [{label}](附件/{quote(dest.name)})")
            if "\n## 附件\n" not in intro:
                intro = intro.rstrip() + "\n\n## 附件\n"
            intro = intro.rstrip() + "\n" + "\n".join(links) + "\n"
        body = intro.rstrip() + "\n\n## 我的摘录\n\n" + entry["note"] + "\n"
        atomic_text(path, f"---\n{header}\n---\n{body}", reserve=reserve)
    except BaseException:
        for dest in added:
            disk_guard.retry_busy(dest.unlink, missing_ok=True)
        raise


class Library:
    def __init__(self, vault):
        self.vault = Path(vault).resolve()
        disk_guard.mkdir(self.vault)

    def folder(self, identifier):
        if not re.fullmatch(ITEM_ID, identifier):
            raise FileNotFoundError
        return check_path(self.vault, self.vault / identifier)

    def stars(self):
        path = check_path(self.vault, self.vault / ".stars.json")
        return json.loads(path.read_text("utf-8")) if path.is_file() else {}

    @disk_guard.writing
    def set_star(self, identifier, value):
        if type(value) is not bool:
            raise BadRequest("星标格式无效")
        if not self.folder(identifier).is_dir():
            raise FileNotFoundError
        stars = self.stars()
        stars[identifier] = value
        atomic_text(self.vault / ".stars.json", json.dumps(stars),
                    reserve=disk_guard.index_reserve(self.vault))

    def install_samples(self):
        marker = self.vault / ".samples-imported"
        if marker.exists():
            return
        for sample in json.loads(SAMPLES.read_text("utf-8")):
            target = self.folder(sample["id"])
            if not target.exists():
                self.insert(sample, [])
        atomic_text(marker, "1\n")

    @disk_guard.writing
    def insert(self, entry, files):
        disk_guard.require(self.vault, 2 * disk_guard.BLOCK)
        with disk_guard.staging(self.vault) as staging:
            staged = staging / entry["id"]
            staged.mkdir()
            write_note(staged, entry, files, initial=True, vault=self.vault)
            disk_guard.retry_busy(staged.rename, self.folder(entry["id"]))
        return entry["id"]

    def create(self, payload):
        entry, files = validated(payload)
        entry.update(id=uuid.uuid4().hex, created=datetime.now().astimezone().isoformat(timespec="seconds"))
        return self.insert(entry, files)

    def detail(self, identifier):
        folder = self.folder(identifier)
        item = read_entry(folder)
        item["starred"] = self.stars().get(identifier, item["starred"])
        return item

    def check_revision(self, identifier, revision):
        item = read_entry(self.folder(identifier))
        if revision != item["revision"]:
            raise Conflict("这条收藏已经更新，请重新打开查看最新版本。")
        return item

    @disk_guard.writing
    def edit(self, identifier, payload):
        existing = self.check_revision(identifier, payload.get("revision"))
        entry, files = validated(payload, existing)
        write_note(self.folder(identifier), entry, files)



