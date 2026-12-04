"""End-to-end analysis of one image -> a case folder with CSV/JSON results and an HTML report."""
from __future__ import annotations

import json
import os
import time
from dataclasses import asdict
from datetime import datetime

import pandas as pd

from . import ai, artifacts, filesystem, image_io, report

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CASES_DIR = os.path.join(ROOT, "cases")


def run(image_path: str, verify_hash: bool = True, log=print, progress=None) -> str:
    started = time.time()
    name = os.path.splitext(os.path.basename(image_path))[0]
    case_dir = os.path.join(CASES_DIR, f"{name}_{datetime.now():%Y%m%d_%H%M%S}")
    os.makedirs(case_dir, exist_ok=True)
    prog = progress or (lambda stage, frac: None)

    log(f"فتح الصورة: {image_path}")
    img, info = image_io.open_image(image_path)
    log(f"النوع: {info.kind} — الحجم: {info.size / 1024**3:.2f} GB — المقاطع: {len(info.segments)}")

    integrity = {}
    if verify_hash:
        log("حساب البصمات (MD5/SHA1/SHA256) للتحقق من سلامة الدليل...")
        computed = image_io.compute_hashes(img, info.size, progress=lambda f: prog("hash", f))
        integrity = {"computed": computed, "comparison": image_io.verify(info, computed)}
        cmp_ = integrity["comparison"]
        if cmp_:
            ok = all(v["match"] for v in cmp_.values())
            log("✅ البصمة مطابقة للبصمة المخزنة — الدليل سليم" if ok else "❌ البصمة غير مطابقة — الدليل قد يكون معدّلاً")
        else:
            log("لا توجد بصمة مخزّنة داخل الصورة للمقارنة")

    block, parts = filesystem.list_partitions(img)
    fss = filesystem.open_filesystems(img, block, parts)
    log(f"الأقسام: {len(parts)} — أنظمة ملفات مقروءة: {', '.join(f'{l}:{t}' for l, _, t, _ in fss) or 'لا يوجد'}")

    records = []
    for label, offset, ftype, fs in fss:
        log(f"مسح نظام الملفات {label} ({ftype})...")
        filesystem.walk_filesystem(fs, label, offset, records=records,
                                   progress=lambda n, p: prog("walk", min(0.99, n / 50000)))
    log(f"تم العثور على {len(records):,} عنصر")
    df = pd.DataFrame(records)
    if df.empty:
        raise RuntimeError("لم يتم العثور على أي نظام ملفات مقروء داخل الصورة")
    for col in ("signature", "entropy", "ext_mismatch", "md5", "mtime", "atime", "ctime", "crtime", "ext", "depth"):
        if col not in df:
            df[col] = None

    log("استخراج آثار النظام (Registry، المتصفحات، EXIF)...")
    art = artifacts.extract_all(img, records, case_dir, log=log)

    log("تشغيل نموذج الذكاء الاصطناعي لكشف الشذوذ...")
    df = ai.score_files(df, now_ts=int(time.time()))
    tl = ai.build_timeline(df, art)

    info_d = asdict(info)
    info_d["partitions"] = parts
    info_d["filesystems"] = [{"label": l, "offset": o, "type": t} for l, o, t, _ in fss]
    info_d["integrity"] = integrity
    findings = ai.make_findings(df, art, info_d)
    findings["narrative"] = ai.narrative(findings)
    findings["analysis_seconds"] = round(time.time() - started, 1)
    findings["analyzed_at"] = datetime.now().isoformat(timespec="seconds")

    df.to_parquet(os.path.join(case_dir, "files.parquet")) if _has_parquet() else df.to_pickle(os.path.join(case_dir, "files.pkl"))
    df.to_csv(os.path.join(case_dir, "files.csv"), index=False, encoding="utf-8-sig")
    tl.to_csv(os.path.join(case_dir, "timeline.csv"), index=False, encoding="utf-8-sig")
    tl.to_pickle(os.path.join(case_dir, "timeline.pkl"))
    with open(os.path.join(case_dir, "artifacts.json"), "w", encoding="utf-8") as fh:
        json.dump(art, fh, ensure_ascii=False, indent=1, default=str)
    with open(os.path.join(case_dir, "findings.json"), "w", encoding="utf-8") as fh:
        json.dump(findings, fh, ensure_ascii=False, indent=1, default=str)
    report.write_html(case_dir, findings, df, tl, art)
    log(f"انتهى التحليل خلال {findings['analysis_seconds']} ثانية — النتائج في {case_dir}")
    return case_dir


def _has_parquet():
    try:
        import pyarrow  # noqa: F401
        return True
    except ImportError:
        return False


def load_case(case_dir: str):
    fp = os.path.join(case_dir, "files.parquet")
    df = pd.read_parquet(fp) if os.path.exists(fp) else pd.read_pickle(os.path.join(case_dir, "files.pkl"))
    tl = pd.read_pickle(os.path.join(case_dir, "timeline.pkl"))
    with open(os.path.join(case_dir, "artifacts.json"), encoding="utf-8") as fh:
        art = json.load(fh)
    with open(os.path.join(case_dir, "findings.json"), encoding="utf-8") as fh:
        findings = json.load(fh)
    return df, tl, art, findings


def list_cases():
    if not os.path.isdir(CASES_DIR):
        return []
    return sorted((d for d in os.listdir(CASES_DIR) if os.path.exists(os.path.join(CASES_DIR, d, "findings.json"))), reverse=True)
