"""AI layer: anomaly detection (Isolation Forest) + explainable rules -> per-file risk score,
timeline building, narrative summary, and an optional local LLM (Ollama) investigator."""
from __future__ import annotations

import json
import math
import re
from datetime import datetime, timezone

import numpy as np
import pandas as pd
import requests
from sklearn.ensemble import IsolationForest

from .filesystem import COMPRESSED_EXTS, COMPRESSED_TYPES, EXECUTABLE_TYPES

SUSPICIOUS_WORDS = {
    "password": "كلمات مرور", "passwd": "كلمات مرور", "credential": "بيانات دخول", "secret": "سري",
    "confidential": "سري", "hack": "اختراق", "keylog": "مسجل لوحة مفاتيح", "mimikatz": "أداة سرقة كلمات مرور",
    "crack": "كسر حماية", "exploit": "استغلال ثغرة", "payload": "حمولة خبيثة", "backdoor": "باب خلفي",
    "rat.": "أداة تحكم عن بعد", "bitcoin": "عملات رقمية", "wallet": "محفظة رقمية", "tor browser": "متصفح Tor",
    "veracrypt": "تشفير", "truecrypt": "تشفير", "ccleaner": "أداة مسح آثار", "eraser": "أداة مسح آثار",
    "sdelete": "أداة مسح آثار", "bleachbit": "أداة مسح آثار", "wiper": "أداة مسح", "nmap": "فحص شبكات",
    "wireshark": "التقاط حزم", "psexec": "تنفيذ عن بعد", "netcat": "اتصال شبكي خام", "nc.exe": "اتصال شبكي خام",
    "steg": "إخفاء بيانات", "تسريب": "تسريب", "سري": "سري",
}
ANTI_FORENSICS = {"ccleaner", "eraser", "sdelete", "bleachbit", "veracrypt", "truecrypt", "timestomp", "wiper", "privazer"}
NOISE_PATHS = re.compile(r"^/(\$|Windows/(WinSxS|servicing|Installer|assembly|Microsoft\.NET|SoftwareDistribution|System32/DriverStore)|"
                         r"Program Files|ProgramData/Microsoft/Windows Defender)", re.IGNORECASE)
USER_AREAS = re.compile(r"/(Users|Documents and Settings)/[^/]+/(Desktop|Documents|Downloads|Pictures|AppData/Local/Temp)|/\$Recycle\.Bin|/RECYCLER|/Temp/", re.IGNORECASE)
EXEC_EXTS = {"exe", "dll", "scr", "bat", "cmd", "ps1", "vbs", "js", "jse", "hta", "msi", "com", "pif", "lnk", "jar"}


def _risk_rules(r, now_ts):
    """Explainable rule hits -> (points, [reasons])."""
    r = {k: (None if isinstance(v, float) and math.isnan(v) else v) for k, v in r.items()}
    pts, why = 0, []
    name_l = r["name"].lower()
    path = r["path"]
    sig, ext = r.get("signature"), r.get("ext", "")
    if r.get("ext_mismatch") == True:  # noqa: E712 (may be numpy bool)
        if sig in EXECUTABLE_TYPES:
            pts += 60; why.append(f"ملف تنفيذي متخفّي بامتداد .{ext or '(بدون)'}")
        else:
            pts += 25; why.append(f"الامتداد .{ext or '(بدون)'} لا يطابق المحتوى ({sig})")
    parts = name_l.split(".")
    if len(parts) >= 3 and parts[-1] in EXEC_EXTS and len(parts[-2]) in (3, 4) and parts[-2] in {"pdf", "doc", "docx", "jpg", "png", "txt", "xls", "xlsx", "mp4"}:
        pts += 55; why.append("امتداد مزدوج مخادع (مثل invoice.pdf.exe)")
    if " " * 5 in r["name"] or "‮" in r["name"]:
        pts += 40; why.append("اسم يحتوي على تمويه (مسافات كثيرة أو عكس اتجاه النص)")
    ent = r.get("entropy")
    if ent is not None and ent > 7.6 and (r.get("size") or 0) > 4096 and sig not in COMPRESSED_TYPES and ext not in COMPRESSED_EXTS:
        pts += 35; why.append(f"عشوائية عالية ({ent:.2f}/8) تدل على تشفير أو إخفاء")
    if sig in EXECUTABLE_TYPES and USER_AREAS.search(path):
        pts += 20; why.append("برنامج تنفيذي في مجلد مستخدم/مؤقت/سلة المحذوفات")
    for w, label in SUSPICIOUS_WORDS.items():
        if w in name_l:
            pts += 30 if w in ANTI_FORENSICS else 20
            why.append(f"اسم مشبوه: «{w}» ({label})")
            break
    if r["deleted"] and (r.get("size") or 0) > 0:
        pts += 10; why.append("ملف محذوف")
        if sig in EXECUTABLE_TYPES or ext in EXEC_EXTS:
            pts += 15; why.append("برنامج تم حذفه")
    m, c = r.get("mtime"), r.get("crtime")
    if m and now_ts and m > now_ts + 86400:
        pts += 25; why.append("تاريخ تعديل في المستقبل (تلاعب بالوقت)")
    if m and m < 315532800 and not path.startswith("/$"):  # before 1980
        pts += 20; why.append("تاريخ قديم بشكل غير منطقي (تلاعب بالوقت)")
    if m and c and c - m > 10 * 365 * 86400:
        pts += 10; why.append("فرق كبير بين تاريخ الإنشاء والتعديل")
    return pts, why


def score_files(df: pd.DataFrame, now_ts: int | None = None) -> pd.DataFrame:
    df = df.copy()
    files = df[~df["is_dir"]].copy()
    if files.empty:
        df["risk"], df["anomaly"], df["reasons"] = 0, 0.0, ""
        return df

    # ---- unsupervised anomaly model over content + metadata features
    ext_freq = files["ext"].fillna("").map(files["ext"].fillna("").value_counts(normalize=True))
    feats = pd.DataFrame({
        "log_size": np.log1p(files["size"].fillna(0)),
        "entropy": files.get("entropy", pd.Series(0, index=files.index)).fillna(0),
        "deleted": files["deleted"].astype(int),
        "mismatch": files.get("ext_mismatch", pd.Series(False, index=files.index)).fillna(False).astype(int),
        "is_exec": files.get("signature", pd.Series(None, index=files.index)).isin(EXECUTABLE_TYPES).astype(int),
        "depth": files.get("depth", pd.Series(0, index=files.index)).fillna(0),
        "ext_rarity": -np.log(ext_freq.fillna(1e-6) + 1e-6),
        "hour": pd.to_datetime(files["mtime"], unit="s", errors="coerce").dt.hour.fillna(12),
        "name_digits": files["name"].str.count(r"\d") / files["name"].str.len().clip(lower=1),
        "user_area": files["path"].str.contains(USER_AREAS).astype(int),
    })
    anomaly = np.zeros(len(files))
    if len(files) >= 20:
        model = IsolationForest(n_estimators=200, contamination="auto", random_state=7)
        model.fit(feats.values)
        raw = -model.score_samples(feats.values)               # higher = more anomalous
        anomaly = (raw - raw.min()) / (raw.max() - raw.min() + 1e-9)
    files["anomaly"] = np.round(anomaly, 3)

    pts, reasons = [], []
    for rec, an in zip(files.to_dict("records"), anomaly):
        p, why = _risk_rules(rec, now_ts)
        if NOISE_PATHS.search(rec["path"]) and not rec.get("ext_mismatch"):
            p = int(p * 0.3)          # OS / program noise
        if an > 0.75:
            p += int((an - 0.75) * 120)
            why.append(f"نمط غير مألوف حسب نموذج الذكاء الاصطناعي ({an:.0%})")
        pts.append(min(100, p))
        reasons.append(" • ".join(why))
    files["risk"] = pts
    files["reasons"] = reasons
    df["risk"] = 0
    df["anomaly"] = 0.0
    df["reasons"] = ""
    df.loc[files.index, ["risk", "anomaly", "reasons"]] = files[["risk", "anomaly", "reasons"]]
    return df


def build_timeline(df: pd.DataFrame, art: dict) -> pd.DataFrame:
    ev = []
    labels = {"crtime": "إنشاء ملف", "mtime": "تعديل ملف", "atime": "وصول لملف", "ctime": "تغيير بيانات ملف"}
    interesting = df[(~df["is_dir"]) & ((df["risk"] > 0) | df["path"].str.contains(USER_AREAS))]
    for col, label in labels.items():
        if col not in interesting:
            continue
        sub = interesting[interesting[col].notna()]
        for r in sub[["path", col, "deleted", "risk"]].itertuples(index=False):
            ev.append({"time": datetime.fromtimestamp(getattr(r, col), tz=timezone.utc), "source": "نظام الملفات",
                       "event": label + (" (محذوف)" if r.deleted else ""), "detail": r.path, "risk": r.risk})

    def add(ts, source, event, detail, risk=0):
        if ts:
            try:
                ev.append({"time": pd.to_datetime(ts, utc=True), "source": source, "event": event, "detail": detail, "risk": risk})
            except Exception:
                pass

    for u in art.get("system", {}).get("usb", []):
        add(u["last_seen"], "Registry", "توصيل جهاز USB", u.get("friendly_name") or u["device"], 15)
    for v in art.get("visits", []):
        add(v["time"], v["browser"], "زيارة موقع", v["url"])
    for d in art.get("downloads", []):
        add(d["time"], d["browser"], "تحميل ملف", f"{d['file']}  ←  {d['url']}", 10)
    for ua in art.get("user_activity", []):
        for x in ua["userassist"]:
            add(x["last_run"], "Registry", f"تشغيل برنامج ({ua['user']})", f"{x['program']} — {x['runs']} مرة")
    for u in art.get("users", []):
        add(u["created_or_changed"], "Registry", "إنشاء/تعديل حساب", u["user"], 5)
    add(art.get("software", {}).get("os", {}).get("install_date"), "Registry", "تثبيت نظام التشغيل", art.get("software", {}).get("os", {}).get("product"))
    add(art.get("system", {}).get("last_shutdown"), "Registry", "آخر إيقاف تشغيل", art.get("system", {}).get("computer_name"))
    tl = pd.DataFrame(ev)
    if tl.empty:
        return tl
    tl["time"] = pd.to_datetime(tl["time"], utc=True)
    return tl.sort_values("time").reset_index(drop=True)


def make_findings(df: pd.DataFrame, art: dict, info: dict) -> dict:
    files = df[~df["is_dir"]]
    sus = files[files["risk"] >= 40].sort_values("risk", ascending=False)
    autoruns = art.get("software", {}).get("autoruns", []) + [a for u in art.get("user_activity", []) for a in u["autoruns"]]
    progs = [p["name"] for p in art.get("software", {}).get("programs", [])]
    anti = sorted({p for p in progs if any(w in p.lower() for w in ANTI_FORENSICS)})
    return {
        "image": info,
        "counts": {
            "files": int(len(files)), "dirs": int(df["is_dir"].sum()), "deleted": int(files["deleted"].sum()),
            "deleted_recoverable": int((files["deleted"] & files["recoverable"].fillna(False).astype(bool)).sum()),
            "suspicious": int(len(sus)), "high_risk": int((files["risk"] >= 70).sum()),
            "disguised_exec": int(((files.get("ext_mismatch") == True) & files.get("signature").isin(EXECUTABLE_TYPES)).sum()),  # noqa: E712
            "encrypted_like": int(files["reasons"].str.contains("عشوائية").sum()),
            "exif_gps": int(sum(1 for e in art.get("exif", []) if e.get("lat") is not None)),
        },
        "system": {"computer": art.get("system", {}).get("computer_name"), "timezone": art.get("system", {}).get("timezone"),
                   "os": art.get("software", {}).get("os", {}), "users": [u["user"] for u in art.get("users", [])]},
        "usb": art.get("system", {}).get("usb", []),
        "anti_forensics_programs": anti,
        "autoruns": autoruns,
        "top_suspicious": sus.head(25)[["path", "risk", "reasons", "deleted", "size"]].to_dict("records"),
        "downloads": art.get("downloads", [])[:20],
        "top_domains": _top_domains(art.get("visits", [])),
    }


def _top_domains(visits, n=15):
    c = {}
    for v in visits:
        m = re.match(r"https?://([^/]+)", v.get("url") or "")
        if m:
            c[m.group(1)] = c.get(m.group(1), 0) + (v.get("visits") or 1)
    return sorted(c.items(), key=lambda x: -x[1])[:n]


def narrative(f: dict) -> str:
    """Template-based Arabic case summary (works without any LLM)."""
    c, s = f["counts"], f["system"]
    lines = []
    osname = s["os"].get("product") if s.get("os") else None
    if s.get("computer") or osname:
        lines.append(f"الجهاز «{s.get('computer') or 'غير معروف'}» يعمل بنظام {osname or 'غير محدد'}"
                     + (f" بالمنطقة الزمنية {s['timezone']}" if s.get("timezone") else "") + ".")
    if s.get("users"):
        lines.append(f"الحسابات الموجودة: {', '.join(s['users'])}.")
    lines.append(f"تم فحص {c['files']:,} ملف، منها {c['deleted']:,} محذوف ({c['deleted_recoverable']:,} قابل للاسترجاع).")
    if c["suspicious"]:
        lines.append(f"نظام الذكاء الاصطناعي علّم {c['suspicious']} ملف كمشبوه، منها {c['high_risk']} بخطورة عالية.")
    if c["disguised_exec"]:
        lines.append(f"⚠️ تم العثور على {c['disguised_exec']} برنامج تنفيذي متخفّي بامتداد مزيف — مؤشر قوي على محاولة إخفاء.")
    if c["encrypted_like"]:
        lines.append(f"يوجد {c['encrypted_like']} ملف محتواه يشبه البيانات المشفّرة.")
    if f["anti_forensics_programs"]:
        lines.append(f"⚠️ برامج مسح آثار/تشفير مثبتة: {', '.join(f['anti_forensics_programs'])}.")
    if f["usb"]:
        lines.append(f"تم توصيل {len(f['usb'])} جهاز تخزين USB بالجهاز.")
    if c["exif_gps"]:
        lines.append(f"{c['exif_gps']} صورة تحتوي على إحداثيات GPS لمكان التصوير.")
    if f["downloads"]:
        lines.append(f"سجل المتصفح يحتوي على {len(f['downloads'])}+ عملية تحميل.")
    if f["top_suspicious"]:
        t = f["top_suspicious"][0]
        lines.append(f"أخطر ملف: {t['path']} (درجة {t['risk']}/100) — {t['reasons'].split(' • ')[0]}.")
    return "\n".join(lines)


# ---------------------------------------------------------------- local LLM (optional)
OLLAMA = "http://localhost:11434"


def ollama_models():
    try:
        r = requests.get(f"{OLLAMA}/api/tags", timeout=2)
        return [m["name"] for m in r.json().get("models", [])]
    except Exception:
        return []


SYSTEM_PROMPT = ("أنت محقق جنائي رقمي خبير. تحلل نتائج فحص صورة قرص (E01). "
                 "أجب بالعربية، اعتمد فقط على الأدلة المعطاة، اذكر مسار الملف أو مصدر الدليل لكل استنتاج، "
                 "وفرّق بوضوح بين الحقيقة المثبتة والاستنتاج المحتمل.")


def ask_llm(model: str, question: str, findings: dict, extra_context: str = "", history=None):
    ctx = json.dumps(findings, ensure_ascii=False, default=str)[:24000]
    msgs = [{"role": "system", "content": SYSTEM_PROMPT + "\n\nملخص الأدلة (JSON):\n" + ctx + ("\n\nسياق إضافي:\n" + extra_context if extra_context else "")}]
    msgs += history or []
    msgs.append({"role": "user", "content": question})
    r = requests.post(f"{OLLAMA}/api/chat", json={"model": model, "messages": msgs, "stream": False, "think": False}, timeout=600)
    r.raise_for_status()
    return r.json()["message"]["content"]
