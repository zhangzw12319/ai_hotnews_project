"""Lossless backups and isolated restore checks for the local reading archive.

python vault_backup.py create demo-vault backups
python vault_backup.py verify backups/example.zip
python vault_backup.py restore backups/example.zip restored-vault

The restore destination must be a new directory. Check it in Obsidian before
selecting it as the working vault. Never replace an open vault with an archive.
"""

import argparse
import hashlib
import json
import os
import re
import stat
import tempfile
import unicodedata
import uuid
import zipfile
from datetime import datetime
from pathlib import Path

import disk_guard
from catalog import Catalog
from library import read_entry


BACKUP_NAME = re.compile(r"shiwen-\d{8}-\d{6}-[0-9a-f]{8}\.zip")
ENTRY_ID = re.compile(r"(?:[0-9a-f]{32}|demo-[a-zA-Z0-9_-]+)")
BLOCK = 1024 * 1024


def _generated(relative):
    parts = relative.split("/")
    top = parts[0]
    # User attachments may legitimately have names beginning with ".pending-".
    entry = parts[1:] if top == ".trash" else parts
    return (top in {".index.sqlite3", ".index.sqlite3-wal", ".index.sqlite3-shm",
                    ".index.sqlite3-journal", ".stars.tmp"}
            or top.startswith((".index-damaged-", ".pending-"))
            or len(entry) == 2 and ENTRY_ID.fullmatch(entry[0]) and entry[1].startswith(".pending-"))


def _parts(relative):
    """Use the same strict, portable filename rules at backup and restore."""
    if not isinstance(relative, str):
        raise ValueError("备份中的路径无效")
    parts = relative.split("/")
    for part in parts:
        if (not part or part in {".", ".."} or part.endswith((" ", "."))
                or re.search(r'[\\:<>"|?*\x00-\x1f]', part)
                or re.fullmatch(r"(?:con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])(?:\..*)?", part, re.I)):
            raise ValueError(f"不支持的路径：{relative}")
    return parts


def _validate_paths(names):
    files = set()
    dirs = set()
    spellings = {}
    for name in names:
        parts = _parts(name)
        if _generated(name):
            raise ValueError(f"备份中包含运行时文件：{name}")
        for end in range(1, len(parts) + 1):
            path = "/".join(parts[:end])
            key = unicodedata.normalize("NFC", path).casefold()
            if spellings.setdefault(key, path) != path or key in files:
                raise ValueError(f"重名的备份路径：{name}")
            if end == len(parts):
                if key in dirs:
                    raise ValueError(f"文件和目录同名：{name}")
                files.add(key)
            else:
                dirs.add(key)
    return len(dirs)


def _is_link(info):
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & 0x400)


def _collect(vault):
    """Stat each canonical file, including attachment bytes stored outside Markdown."""
    files = {}
    pending = [vault]
    while pending:
        for path in pending.pop().iterdir():
            name = path.relative_to(vault).as_posix()
            if _generated(name):
                continue
            info = path.lstat()
            if _is_link(info):
                raise ValueError(f"备份不跟随链接：{name}")
            if stat.S_ISDIR(info.st_mode):
                pending.append(path)
            elif stat.S_ISREG(info.st_mode):
                files[name] = (info.st_size, info.st_mtime_ns, info.st_ino)
            else:
                raise ValueError(f"非常规文件：{name}")
    _validate_paths(files)
    return files


def _copy_digest(source, target, limit):
    digest = hashlib.sha256()
    size = 0
    while block := source.read(BLOCK):
        if size + len(block) > limit:
            raise ValueError("文件大小已变化，请检查资料后重试")
        target.write(block)
        digest.update(block)
        size += len(block)
    return {"sha256": digest.hexdigest(), "size": size}


def _backup_info(path):
    info = path.stat()
    return {"name": path.name, "size": info.st_size,
            "created": datetime.fromtimestamp(info.st_mtime).astimezone().isoformat(timespec="seconds")}


def list_backups(backup_dir):
    folder = Path(backup_dir)
    if not folder.is_dir():
        return []
    result = [_backup_info(path) for path in folder.iterdir()
              if BACKUP_NAME.fullmatch(path.name) and path.is_file() and not _is_link(path.lstat())]
    return sorted(result, key=lambda b: (b["created"], b["name"]), reverse=True)


@disk_guard.writing
def create_backup(vault, backup_dir):
    vault = Path(vault).resolve(strict=True)
    backup_dir = Path(backup_dir).resolve()
    if backup_dir.is_relative_to(vault):
        raise ValueError("备份目录应放在资料库外")
    snapshot = _collect(vault)
    # Never count on compression. Include deflate expansion, both filename
    # records, ZIP64 headers, the JSON manifest and a staging directory.
    cost = sum(info[0] + info[0] // 64 + 6 * len(name.encode()) + 1024
               for name, info in snapshot.items())
    disk_guard.require(backup_dir, disk_guard.allocated(cost + 1024) + disk_guard.BLOCK)
    disk_guard.mkdir(backup_dir)
    now = datetime.now().astimezone()
    name = f"shiwen-{now:%Y%m%d-%H%M%S}-{uuid.uuid4().hex[:8]}.zip"
    path = backup_dir / name
    with disk_guard.staging(backup_dir) as work:
        staging = work / "archive.zip"
        records = {}
        with zipfile.ZipFile(staging, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=1) as archive:
            for relative in sorted(snapshot):
                with (vault / relative).open("rb") as src, archive.open("vault/" + relative, "w", force_zip64=True) as dst:
                    records[relative] = _copy_digest(src, dst, snapshot[relative][0])
            manifest = {"format": "shiwen-vault-v1", "created": now.isoformat(), "files": records}
            archive.writestr("manifest.json", json.dumps(manifest, ensure_ascii=False).encode("utf-8"))
        if _collect(vault) != snapshot:
            raise ValueError("资料库在备份时发生变更，请重试")
        if path.exists():
            raise ValueError("备份名称已被占用，请重试")
        disk_guard.require(backup_dir)
        disk_guard.retry_busy(staging.rename, path)
    return {**_backup_info(path), "files": len(records)}


def _unique_keys(pairs):
    values = {}
    for key, value in pairs:
        if key in values:
            raise ValueError(f"校验清单含重复键：{key}")
        values[key] = value
    return values


def _extract_verified(path, target):
    try:
        with zipfile.ZipFile(path) as archive:
            infos = archive.infolist()
            members = {info.filename: info for info in infos}
            if len(members) != len(infos) or "manifest.json" not in members:
                raise ValueError("备份清单缺失或有重复文件")
            for info in infos:
                file_type = stat.S_IFMT(info.external_attr >> 16)
                if (info.is_dir() or info.flag_bits & 1 or info.external_attr & 0x400
                        or file_type not in (0, stat.S_IFREG)):
                    raise ValueError(f"备份含不支持的 ZIP 条目：{info.filename}")
            with archive.open("manifest.json") as stream:
                manifest = json.load(stream, object_pairs_hook=_unique_keys)
            if not isinstance(manifest, dict) or manifest.get("format") != "shiwen-vault-v1":
                raise ValueError("无法识别备份格式")
            records = manifest.get("files")
            if not isinstance(records, dict):
                raise ValueError("文件校验清单无效")
            directories = _validate_paths(records)
            if set(members) != {"manifest.json", *("vault/" + name for name in records)}:
                raise ValueError("归档文件和校验清单不一致")
            # Check extracted sizes, not compressed sizes. The rebuilt index
            # additionally enforces its own growth limit in this same directory.
            files = sum(disk_guard.allocated(members["vault/" + name].file_size) for name in records)
            disk_guard.require(target, directories * disk_guard.BLOCK + files)
            for relative, record in records.items():
                info = members["vault/" + relative]
                if (not isinstance(record, dict) or type(record.get("size")) is not int
                        or record["size"] != info.file_size
                        or not isinstance(record.get("sha256"), str)
                        or not re.fullmatch("[0-9a-f]{64}", record["sha256"])):
                    raise ValueError(f"文件校验清单无效：{relative}")
                dest = target.joinpath(*_parts(relative))
                dest.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(info) as src, dest.open("xb") as dst:
                    actual = _copy_digest(src, dst, info.file_size)
                if actual != record:
                    raise ValueError(f"文件校验失败：{relative}")
            return records
    except (zipfile.BadZipFile, zipfile.LargeZipFile, NotImplementedError, UnicodeError) as error:
        raise ValueError("ZIP 备份已损坏或格式不正确") from error


def _restore_check(path, staged):
    records = _extract_verified(path, staged)
    active = set()
    legacy = set()
    for relative in records:
        parts = relative.split("/")
        if len(parts) > 1 and ENTRY_ID.fullmatch(parts[0]):
            active.add(parts[0])
        elif len(parts) > 2 and parts[0] == ".trash" and ENTRY_ID.fullmatch(parts[1]):
            legacy.add(parts[1])
    for identifier in active:
        if f"{identifier}/收藏.md" not in records:
            raise ValueError(f"条目缺少 Markdown：{identifier}")
    # Legacy archived items stay at their original paths. The manifest already
    # verified every byte, including their Markdown, timestamps and attachments.
    index = Catalog(staged, read_entry)
    index.rebuild()
    if len(active) != index.stats()["total"]:
        raise ValueError("重建索引后的条目数与原始文件不符")
    report = {"name": path.name, "files": len(records), "items": len(active)}
    if legacy:
        report["legacyItems"] = len(legacy)
    return report


@disk_guard.writing
def verify_backup(archive):
    path = Path(archive)
    disk_guard.require(path.parent, disk_guard.BLOCK)
    with tempfile.TemporaryDirectory(prefix="shiwen-verify-", dir=path.parent) as work:
        return _restore_check(path, Path(work))


@disk_guard.writing
def restore_backup(archive, target):
    path = Path(archive)
    target = Path(target).absolute()
    if os.path.lexists(target):
        raise ValueError("恢复目录必须是一个尚不存在的新目录")
    disk_guard.mkdir(target.parent)
    with disk_guard.staging(target.parent) as work:
        staged = work / "vault"
        disk_guard.mkdir(staged)
        report = _restore_check(path, staged)
        if os.path.lexists(target):
            raise ValueError("恢复目录已被占用")
        disk_guard.require(target.parent)
        disk_guard.retry_busy(staged.rename, target)
    return {**report, "target": str(target)}


def main():
    parser = argparse.ArgumentParser(description="拾闻本地知识库备份与恢复")
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("create", help="创建包含原始附件的 ZIP 备份")
    create.add_argument("vault")
    create.add_argument("backup_dir")
    verify = commands.add_parser("verify", help="在临时目录校验文件并重建索引")
    verify.add_argument("archive")
    restore = commands.add_parser("restore", help="恢复到尚不存在的新目录")
    restore.add_argument("archive")
    restore.add_argument("target")
    args = parser.parse_args()
    try:
        if args.command == "create":
            result = create_backup(args.vault, args.backup_dir)
        elif args.command == "verify":
            result = verify_backup(args.archive)
        else:
            result = restore_backup(args.archive, args.target)
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
