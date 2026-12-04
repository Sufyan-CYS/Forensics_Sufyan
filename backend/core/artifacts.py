"""Windows artifact extraction: registry hives, browser history, JPEG EXIF."""
from __future__ import annotations

import codecs
import io
import os
import re
import sqlite3
import struct
from datetime import datetime, timezone

from Registry import Registry

from .filesystem import read_file


def _iso(ts):
    if ts is None:
        return None
    if isinstance(ts, datetime):
        return ts.replace(tzinfo=timezone.utc).isoformat(timespec="seconds") if ts.tzinfo is None else ts.isoformat(timespec="seconds")
    try:
        return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="seconds")
    except (OverflowError, OSError, ValueError):
        return None


def _val(key, name, default=None):
    try:
        return key.value(name).value()
    except Registry.RegistryValueNotFoundException:
        return default


def _sub(key, path):
    try:
        return key.find_key(path)
    except Registry.RegistryKeyNotFoundException:
        return None


def _extract(img, rec, dest_dir):
    os.makedirs(dest_dir, exist_ok=True)
    safe = re.sub(r"[^\w.-]", "_", rec["path"].strip("/"))[-150:]
    out = os.path.join(dest_dir, f"{rec['partition']}_{rec['inode']}_{safe}")
    with open(out, "wb") as fh:
        fh.write(read_file(img, rec["fs_offset"], rec["inode"]))
    return out


def find_records(records, pattern):
    rx = re.compile(pattern, re.IGNORECASE)
    return [r for r in records if not r["is_dir"] and r.get("inode") and not r["deleted"] and rx.search(r["path"])]


# ---------------------------------------------------------------- registry
def parse_software(path):
    reg = Registry.Registry(path)
    out = {"os": {}, "programs": [], "autoruns": []}
    cv = _sub(reg.root(), r"Microsoft\Windows NT\CurrentVersion")
    if cv:
        out["os"] = {
            "product": _val(cv, "ProductName"), "build": _val(cv, "CurrentBuild"),
            "display_version": _val(cv, "DisplayVersion"), "owner": _val(cv, "RegisteredOwner"),
            "organization": _val(cv, "RegisteredOrganization"), "install_date": _iso(_val(cv, "InstallDate")),
        }
    for base in (r"Microsoft\Windows\CurrentVersion\Uninstall", r"WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"):
        k = _sub(reg.root(), base)
        if not k:
            continue
        for sk in k.subkeys():
            name = _val(sk, "DisplayName")
            if name:
                out["programs"].append({"name": name, "version": _val(sk, "DisplayVersion"), "publisher": _val(sk, "Publisher"),
                                        "install_date": _val(sk, "InstallDate"), "key_modified": _iso(sk.timestamp())})
    for base in (r"Microsoft\Windows\CurrentVersion\Run", r"Microsoft\Windows\CurrentVersion\RunOnce",
                 r"WOW6432Node\Microsoft\Windows\CurrentVersion\Run"):
        k = _sub(reg.root(), base)
        if k:
            for v in k.values():
                out["autoruns"].append({"scope": "System", "key": base, "name": v.name(), "command": str(v.value())})
    return out


def parse_system(path):
    reg = Registry.Registry(path)
    out = {"computer_name": None, "timezone": None, "usb": [], "network": [], "last_shutdown": None}
    current = _val(_sub(reg.root(), "Select"), "Current", 1) if _sub(reg.root(), "Select") else 1
    cs = _sub(reg.root(), f"ControlSet{current:03d}")
    if not cs:
        return out
    k = _sub(cs, r"Control\ComputerName\ComputerName")
    if k:
        out["computer_name"] = _val(k, "ComputerName")
    k = _sub(cs, r"Control\TimeZoneInformation")
    if k:
        out["timezone"] = _val(k, "TimeZoneKeyName") or _val(k, "StandardName")
    k = _sub(cs, r"Control\Windows")
    if k:
        raw = _val(k, "ShutdownTime")
        if isinstance(raw, bytes) and len(raw) == 8:
            ft = struct.unpack("<Q", raw)[0]
            out["last_shutdown"] = _iso(ft / 1e7 - 11644473600)
    k = _sub(cs, r"Enum\USBSTOR")
    if k:
        for dev in k.subkeys():
            for inst in dev.subkeys():
                out["usb"].append({"device": dev.name(), "serial": inst.name(),
                                   "friendly_name": _val(inst, "FriendlyName"), "last_seen": _iso(inst.timestamp())})
    k = _sub(cs, r"Services\Tcpip\Parameters\Interfaces")
    if k:
        for iface in k.subkeys():
            ip = _val(iface, "DhcpIPAddress") or _val(iface, "IPAddress")
            if isinstance(ip, list):
                ip = ", ".join(ip)
            if ip and ip != "0.0.0.0":
                out["network"].append({"interface": iface.name(), "ip": ip, "dhcp_server": _val(iface, "DhcpServer"),
                                       "domain": _val(iface, "DhcpDomain") or _val(iface, "Domain")})
    return out


def parse_sam(path):
    reg = Registry.Registry(path)
    k = _sub(reg.root(), r"SAM\Domains\Account\Users\Names")
    return [{"user": u.name(), "created_or_changed": _iso(u.timestamp())} for u in k.subkeys()] if k else []


def _utf16_name(data):
    if not isinstance(data, bytes):
        return None
    end = data.find(b"\x00\x00")
    while end != -1 and end % 2:
        end = data.find(b"\x00\x00", end + 1)
    return data[: end if end != -1 else len(data)].decode("utf-16le", "ignore") or None


def parse_ntuser(path, user):
    reg = Registry.Registry(path)
    out = {"user": user, "recent_docs": [], "run_mru": [], "typed_paths": [], "searches": [], "userassist": [], "autoruns": []}
    root = reg.root()
    k = _sub(root, r"Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs")
    if k:
        for v in k.values():
            if v.name() != "MRUListEx":
                n = _utf16_name(v.value())
                if n:
                    out["recent_docs"].append(n)
    k = _sub(root, r"Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU")
    if k:
        out["run_mru"] = [re.sub(r"\\1$", "", str(v.value())) for v in k.values() if v.name() != "MRUList"]
    k = _sub(root, r"Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths")
    if k:
        out["typed_paths"] = [str(v.value()) for v in k.values()]
    k = _sub(root, r"Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery")
    if k:
        out["searches"] = [n for v in k.values() if v.name() != "MRUListEx" for n in [_utf16_name(v.value())] if n]
    k = _sub(root, r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist")
    if k:
        for guid in k.subkeys():
            count = _sub(guid, "Count")
            if not count:
                continue
            for v in count.values():
                name = codecs.decode(v.name(), "rot_13")
                data = v.value()
                if isinstance(data, bytes) and len(data) >= 68:
                    runs = struct.unpack("<I", data[4:8])[0]
                    ft = struct.unpack("<Q", data[60:68])[0]
                    last = _iso(ft / 1e7 - 11644473600) if ft else None
                    out["userassist"].append({"program": name, "runs": runs, "last_run": last})
    for base in (r"Software\Microsoft\Windows\CurrentVersion\Run", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"):
        k = _sub(root, base)
        if k:
            for v in k.values():
                out["autoruns"].append({"scope": user, "key": base, "name": v.name(), "command": str(v.value())})
    return out


# ---------------------------------------------------------------- browsers
def _webkit(us):
    return _iso(us / 1e6 - 11644473600) if us else None


def parse_chromium(path, browser, user):
    con = sqlite3.connect(f"file:{path}?mode=ro&immutable=1", uri=True)
    visits, downloads = [], []
    try:
        for url, title, count, last in con.execute("SELECT url, title, visit_count, last_visit_time FROM urls ORDER BY last_visit_time DESC"):
            visits.append({"browser": browser, "user": user, "url": url, "title": title, "visits": count, "time": _webkit(last)})
    except sqlite3.Error:
        pass
    try:
        q = ("SELECT d.target_path, d.start_time, d.total_bytes, "
             "(SELECT url FROM downloads_url_chains c WHERE c.id=d.id ORDER BY chain_index DESC LIMIT 1) "
             "FROM downloads d ORDER BY d.start_time DESC")
        for target, start, total, url in con.execute(q):
            downloads.append({"browser": browser, "user": user, "file": target, "url": url, "bytes": total, "time": _webkit(start)})
    except sqlite3.Error:
        pass
    con.close()
    return visits, downloads


def parse_firefox(path, user):
    con = sqlite3.connect(f"file:{path}?mode=ro&immutable=1", uri=True)
    visits = []
    try:
        for url, title, count, last in con.execute("SELECT url, title, visit_count, last_visit_date FROM moz_places WHERE last_visit_date IS NOT NULL ORDER BY last_visit_date DESC"):
            visits.append({"browser": "Firefox", "user": user, "url": url, "title": title, "visits": count, "time": _iso(last / 1e6) if last else None})
    except sqlite3.Error:
        pass
    con.close()
    return visits


# ---------------------------------------------------------------- EXIF
def jpeg_exif(data: bytes):
    try:
        from PIL import Image, ExifTags
    except ImportError:
        return None
    try:
        im = Image.open(io.BytesIO(data))
        exif = im.getexif()
    except Exception:
        return None
    if not exif:
        return None
    tags = {ExifTags.TAGS.get(k, k): v for k, v in exif.items()}
    out = {"make": tags.get("Make"), "model": tags.get("Model"), "datetime": tags.get("DateTime"), "software": tags.get("Software")}
    try:
        gps = exif.get_ifd(0x8825)
        if gps and 2 in gps and 4 in gps:
            def dms(v):
                return float(v[0]) + float(v[1]) / 60 + float(v[2]) / 3600
            lat, lon = dms(gps[2]), dms(gps[4])
            if gps.get(1) == "S":
                lat = -lat
            if gps.get(3) == "W":
                lon = -lon
            out["lat"], out["lon"] = round(lat, 6), round(lon, 6)
    except Exception:
        pass
    out = {k: (str(v).strip("\x00 ") if v is not None and not isinstance(v, float) else v) for k, v in out.items()}
    return out if any(out.values()) else None


# ---------------------------------------------------------------- driver
def _user_from_path(path):
    m = re.search(r"/(?:Users|Documents and Settings)/([^/]+)/", path, re.IGNORECASE)
    return m.group(1) if m else "?"


def extract_all(img, records, work_dir, log=print):
    hive_dir = os.path.join(work_dir, "hives")
    res = {"system": {}, "software": {}, "users": [], "user_activity": [], "visits": [], "downloads": [], "exif": [], "errors": []}

    def attempt(label, fn):
        try:
            return fn()
        except Exception as e:  # corrupt / partial artifacts must not stop the analysis
            res["errors"].append(f"{label}: {e}")
            return None

    for rec in find_records(records, r"/Windows/System32/config/SYSTEM$")[:1]:
        log("Registry: SYSTEM")
        res["system"] = attempt("SYSTEM", lambda: parse_system(_extract(img, rec, hive_dir))) or {}
    for rec in find_records(records, r"/Windows/System32/config/SOFTWARE$")[:1]:
        log("Registry: SOFTWARE")
        res["software"] = attempt("SOFTWARE", lambda: parse_software(_extract(img, rec, hive_dir))) or {}
    for rec in find_records(records, r"/Windows/System32/config/SAM$")[:1]:
        log("Registry: SAM")
        res["users"] = attempt("SAM", lambda: parse_sam(_extract(img, rec, hive_dir))) or []
    for rec in find_records(records, r"/(Users|Documents and Settings)/[^/]+/NTUSER\.DAT$"):
        user = _user_from_path(rec["path"])
        log(f"Registry: NTUSER ({user})")
        r = attempt(f"NTUSER {user}", lambda: parse_ntuser(_extract(img, rec, hive_dir), user))
        if r:
            res["user_activity"].append(r)

    db_dir = os.path.join(work_dir, "browsers")
    for rec in find_records(records, r"/(Google/Chrome|Microsoft/Edge|BraveSoftware/Brave-Browser|Opera Software/[^/]+)/.*/History$"):
        browser = "Edge" if "Microsoft/Edge" in rec["path"] else "Brave" if "Brave" in rec["path"] else "Opera" if "Opera" in rec["path"] else "Chrome"
        user = _user_from_path(rec["path"])
        log(f"Browser: {browser} ({user})")
        r = attempt(f"{browser} {user}", lambda: parse_chromium(_extract(img, rec, db_dir), browser, user))
        if r:
            res["visits"] += r[0]
            res["downloads"] += r[1]
    for rec in find_records(records, r"/Mozilla/Firefox/Profiles/[^/]+/places\.sqlite$"):
        user = _user_from_path(rec["path"])
        log(f"Browser: Firefox ({user})")
        res["visits"] += attempt(f"Firefox {user}", lambda: parse_firefox(_extract(img, rec, db_dir), user)) or []

    jpgs = [r for r in records if r.get("signature") == "JPEG image" and r.get("recoverable") and r.get("inode")
            and "/Windows/" not in r["path"] and "/Program Files" not in r["path"]][:3000]
    if jpgs:
        log(f"EXIF: {len(jpgs)} images")
    for rec in jpgs:
        try:
            data = read_file(img, rec["fs_offset"], rec["inode"], max_bytes=256 * 1024)
        except Exception:
            continue
        ex = jpeg_exif(data)
        if ex:
            ex.update({"path": rec["path"], "deleted": rec["deleted"], "partition": rec["partition"], "inode": rec["inode"]})
            res["exif"].append(ex)
    return res
