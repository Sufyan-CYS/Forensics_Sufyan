"""Partition discovery, file-system walking (including deleted entries) and per-file content features."""
from __future__ import annotations

import hashlib
import math
from collections import Counter

import pytsk3

HEAD_BYTES = 1024 * 1024          # bytes read per file for signature / entropy
FULL_HASH_LIMIT = 50 * 1024 * 1024  # files up to this size get a full MD5
MAX_ENTRIES = 400_000

# (magic, offset, detected type, extensions that legitimately carry it)
SIGNATURES = [
    (b"MZ", 0, "Windows executable", {"exe", "dll", "sys", "scr", "com", "ocx", "cpl", "drv", "efi", "mui", "msstyles", "ax", "acm", "tlb", "winmd", "pyd", "node", "fon", "mun", "tsp", "rll", "pif", "ime", "mof", "nls", "iec", "dep"}),
    (b"\x7fELF", 0, "Linux executable", {"", "so", "elf", "bin", "o", "ko"}),
    (b"\xff\xd8\xff", 0, "JPEG image", {"jpg", "jpeg", "jpe", "jfif", "thumb"}),
    (b"\x89PNG\r\n\x1a\n", 0, "PNG image", {"png"}),
    (b"GIF8", 0, "GIF image", {"gif"}),
    (b"%PDF", 0, "PDF document", {"pdf"}),
    (b"PK\x03\x04", 0, "ZIP / Office", {"zip", "docx", "xlsx", "pptx", "jar", "apk", "odt", "ods", "odp", "epub", "xpi", "crx", "nupkg", "whl", "vsix", "appx", "msix", "kmz", "3mf", "xps", "ipa"}),
    (b"Rar!\x1a\x07", 0, "RAR archive", {"rar"}),
    (b"7z\xbc\xaf\x27\x1c", 0, "7-Zip archive", {"7z"}),
    (b"\x1f\x8b", 0, "GZIP archive", {"gz", "tgz", "svgz"}),
    (b"MSCF", 0, "CAB archive", {"cab", "msu"}),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 0, "OLE (old Office/MSI)", {"doc", "xls", "ppt", "msi", "msg", "db", "dot", "xlt", "pps", "vsd", "pub", "msp", "mst", "suo", "ost", "automaticdestinations-ms", "cat"}),
    (b"SQLite format 3\x00", 0, "SQLite database", {"sqlite", "sqlite3", "db", "db3", "", "sqlitedb", "storage", "localstorage"}),
    (b"regf", 0, "Registry hive", {"", "dat", "hve", "hiv", "sav", "log1", "log2", "bak", "old"}),
    (b"ElfFile\x00", 0, "Windows event log", {"evtx"}),
    (b"L\x00\x00\x00\x01\x14\x02\x00", 0, "Windows shortcut (LNK)", {"lnk"}),
    (b"MAM\x04", 0, "Prefetch (compressed)", {"pf"}),
    (b"SCCA", 4, "Prefetch", {"pf"}),
    (b"ID3", 0, "MP3 audio", {"mp3"}),
    (b"OggS", 0, "OGG media", {"ogg", "oga", "ogv", "opus"}),
    (b"fLaC", 0, "FLAC audio", {"flac"}),
    (b"ftyp", 4, "MP4/MOV video", {"mp4", "m4a", "m4v", "mov", "3gp", "3g2", "heic", "heif", "avif", "f4v"}),
    (b"\x1a\x45\xdf\xa3", 0, "Matroska video", {"mkv", "webm", "mka"}),
    (b"RIFF", 0, "RIFF (WAV/AVI/WEBP)", {"wav", "avi", "webp", "ani", "rmi"}),
    (b"{\\rtf", 0, "RTF document", {"rtf", "doc"}),
    (b"II*\x00", 0, "TIFF image", {"tif", "tiff", "dng", "nef", "cr2", "arw"}),
    (b"MM\x00*", 0, "TIFF image", {"tif", "tiff", "dng", "nef"}),
    (b"EVF\x09\x0d\x0a\xff\x00", 0, "EWF evidence file", {"e01", "s01", "l01"}),
    (b"-FVE-FS-", 3, "BitLocker volume", {""}),
    (b"VeraCrypt", 0, "VeraCrypt", {""}),
]
EXECUTABLE_TYPES = {"Windows executable", "Linux executable"}
COMPRESSED_TYPES = {"JPEG image", "PNG image", "GIF image", "ZIP / Office", "RAR archive", "7-Zip archive",
                    "GZIP archive", "CAB archive", "MP3 audio", "OGG media", "FLAC audio", "MP4/MOV video",
                    "Matroska video", "PDF document", "Prefetch (compressed)", "RIFF (WAV/AVI/WEBP)", "EWF evidence file"}
COMPRESSED_EXTS = {"jpg", "jpeg", "png", "gif", "zip", "rar", "7z", "gz", "mp3", "mp4", "mov", "mkv", "webm", "webp",
                   "docx", "xlsx", "pptx", "pdf", "cab", "jar", "apk", "msi", "avi", "m4a", "ogg", "flac", "heic",
                   "xz", "bz2", "zst", "lz4", "br", "woff", "woff2", "jxl", "avif", "pak", "dat", "bin", "pf", "etl"}


def detect_signature(head: bytes):
    for magic, off, kind, exts in SIGNATURES:
        if head[off:off + len(magic)] == magic:
            return kind, exts
    return None, None


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def list_partitions(img):
    """Returns (block_size, [partition dicts])."""
    try:
        vol = pytsk3.Volume_Info(img)
    except IOError:
        return 512, []
    parts = []
    for p in vol:
        parts.append({
            "addr": p.addr,
            "start_sector": p.start,
            "sectors": p.len,
            "description": p.desc.decode("utf-8", "replace"),
            "allocated": p.flags == pytsk3.TSK_VS_PART_FLAG_ALLOC,
        })
    return vol.info.block_size, parts


FS_NAMES = {
    pytsk3.TSK_FS_TYPE_NTFS: "NTFS", pytsk3.TSK_FS_TYPE_FAT12: "FAT12", pytsk3.TSK_FS_TYPE_FAT16: "FAT16",
    pytsk3.TSK_FS_TYPE_FAT32: "FAT32", pytsk3.TSK_FS_TYPE_EXFAT: "exFAT", pytsk3.TSK_FS_TYPE_EXT2: "ext2",
    pytsk3.TSK_FS_TYPE_EXT3: "ext3", pytsk3.TSK_FS_TYPE_EXT4: "ext4", pytsk3.TSK_FS_TYPE_HFS: "HFS+",
    pytsk3.TSK_FS_TYPE_ISO9660: "ISO9660",
}


def open_filesystems(img, block_size, partitions):
    """Returns [(label, byte_offset, fs_type_name, FS_Info)]."""
    found = []
    for p in partitions:
        if not p["allocated"]:
            continue
        offset = p["start_sector"] * block_size
        try:
            fs = pytsk3.FS_Info(img, offset=offset)
        except IOError:
            continue
        name = FS_NAMES.get(fs.info.ftype, str(fs.info.ftype))
        found.append((f"P{p['addr']}", offset, name, fs))
    if not found:  # no partition table: the image may be a single volume
        try:
            fs = pytsk3.FS_Info(img, offset=0)
            found.append(("P0", 0, FS_NAMES.get(fs.info.ftype, str(fs.info.ftype)), fs))
        except IOError:
            pass
    return found


def _ts(v):
    return int(v) if v and v > 0 else None


def walk_filesystem(fs, label, offset, progress=None, records=None):
    """Recursively lists every entry (allocated + deleted) with content features."""
    records = [] if records is None else records
    visited = set()

    def recurse(directory, parent_path, depth):
        for entry in directory:
            if len(records) >= MAX_ENTRIES:
                return
            try:
                name = entry.info.name.name.decode("utf-8", "replace")
            except Exception:
                continue
            if name in (".", "..") or name.endswith("(Volume Label Entry)"):
                continue
            meta = entry.info.meta
            name_unalloc = bool(entry.info.name.flags & pytsk3.TSK_FS_NAME_FLAG_UNALLOC)
            path = f"{parent_path}/{name}"
            if meta is None:
                records.append({"partition": label, "fs_offset": offset, "inode": None, "path": path, "name": name,
                                "is_dir": False, "deleted": True, "size": 0, "recoverable": False})
                continue

            if meta.type not in (pytsk3.TSK_FS_META_TYPE_REG, pytsk3.TSK_FS_META_TYPE_DIR, pytsk3.TSK_FS_META_TYPE_VIRT_DIR):
                continue  # volume labels, TSK virtual files ($MBR, $FAT1...), links
            meta_unalloc = bool(meta.flags & pytsk3.TSK_FS_META_FLAG_UNALLOC)
            is_dir = meta.type in (pytsk3.TSK_FS_META_TYPE_DIR, pytsk3.TSK_FS_META_TYPE_VIRT_DIR)
            deleted = name_unalloc or meta_unalloc
            rec = {
                "partition": label, "fs_offset": offset, "inode": int(meta.addr), "path": path, "name": name,
                "is_dir": is_dir, "deleted": deleted, "size": int(meta.size or 0),
                "mtime": _ts(meta.mtime), "atime": _ts(meta.atime), "ctime": _ts(meta.ctime), "crtime": _ts(meta.crtime),
                # meta reused by a new file -> content no longer belongs to the deleted name
                "recoverable": not (name_unalloc and not meta_unalloc),
                "depth": depth,
            }
            ext = name.rsplit(".", 1)[-1].lower() if "." in name.strip(".") else ""
            rec["ext"] = ext

            if not is_dir and meta.type == pytsk3.TSK_FS_META_TYPE_REG and rec["size"] > 0 and rec["recoverable"]:
                _content_features(entry, rec, ext)
            records.append(rec)
            if progress and len(records) % 500 == 0:
                progress(len(records), path)

            if is_dir and (not deleted or name == "$OrphanFiles") and depth < 64:
                key = (label, int(meta.addr))
                if key in visited:
                    continue
                visited.add(key)
                try:
                    recurse(entry.as_directory(), path, depth + 1)
                except IOError:
                    pass

    recurse(fs.open_dir(path="/"), "", 0)
    return records


def _content_features(entry, rec, ext):
    try:
        head = entry.read_random(0, min(rec["size"], HEAD_BYTES))
    except IOError:
        rec["read_error"] = True
        return
    kind, exts = detect_signature(head)
    rec["signature"] = kind
    rec["entropy"] = round(entropy(head), 3)
    rec["ext_mismatch"] = bool(kind and exts is not None and ext not in exts)
    if rec["size"] <= FULL_HASH_LIMIT:
        try:
            md5 = hashlib.md5(head)
            off = len(head)
            while off < rec["size"]:
                chunk = entry.read_random(off, min(4 * 1024 * 1024, rec["size"] - off))
                if not chunk:
                    break
                md5.update(chunk)
                off += len(chunk)
            rec["md5"] = md5.hexdigest()
        except IOError:
            pass


def read_file(img, fs_offset: int, inode: int, max_bytes: int | None = None) -> bytes:
    """Extracts a file's content by inode (works for recoverable deleted files too)."""
    fs = pytsk3.FS_Info(img, offset=fs_offset)
    f = fs.open_meta(inode=inode)
    size = int(f.info.meta.size or 0)
    if max_bytes:
        size = min(size, max_bytes)
    out, off = bytearray(), 0
    while off < size:
        chunk = f.read_random(off, min(8 * 1024 * 1024, size - off))
        if not chunk:
            break
        out += chunk
        off += len(chunk)
    return bytes(out)
