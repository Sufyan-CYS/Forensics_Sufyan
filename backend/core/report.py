"""Self-contained Arabic (RTL) forensic report; print it to PDF from any browser."""
from __future__ import annotations

import html
import os

import pandas as pd

CSS = """
:root{--bg:#f6f7f9;--card:#fff;--ink:#1b1f24;--muted:#5d6670;--line:#e3e6ea;--accent:#1d4ed8;--bad:#b42318;--warn:#b54708;--ok:#067647}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.7 Tahoma,'Segoe UI',Arial,sans-serif}
main{max-width:1000px;margin:auto;padding:24px 16px}h1{font-size:26px;margin:0}h2{font-size:19px;border-bottom:2px solid var(--line);padding-bottom:6px;margin-top:34px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px 18px;margin:12px 0}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}.stat{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px}
.stat b{display:block;font-size:24px}.stat span{color:var(--muted);font-size:13px}
table{width:100%;border-collapse:collapse;font-size:13px;background:var(--card)}th,td{border:1px solid var(--line);padding:6px 8px;text-align:right;vertical-align:top}
th{background:#eef1f5}td.ltr,code{direction:ltr;unicode-bidi:embed;font-family:Consolas,monospace;word-break:break-all}
.pill{display:inline-block;padding:1px 9px;border-radius:99px;color:#fff;font-weight:bold;font-size:12px}
.hi{background:var(--bad)}.md{background:var(--warn)}.lo{background:var(--ok)}.muted{color:var(--muted)}pre{white-space:pre-wrap;margin:0;font-family:inherit}
@media print{body{background:#fff}.card,.stat{break-inside:avoid}}
"""


def _e(x):
    return html.escape("" if x is None or (isinstance(x, float) and pd.isna(x)) else str(x))


def _table(rows, cols, ltr=()):
    if not rows:
        return '<p class="muted">لا يوجد.</p>'
    head = "".join(f"<th>{_e(lbl)}</th>" for _, lbl in cols)
    body = "".join("<tr>" + "".join(f'<td class="{"ltr" if k in ltr else ""}">{_e(r.get(k))}</td>' for k, _ in cols) + "</tr>" for r in rows)
    return f"<table><tr>{head}</tr>{body}</table>"


def _pill(risk):
    cls = "hi" if risk >= 70 else "md" if risk >= 40 else "lo"
    return f'<span class="pill {cls}">{int(risk)}</span>'


def write_html(case_dir, f, df, tl, art):
    img = f["image"]
    c = f["counts"]
    integ = img.get("integrity", {})
    hash_rows = []
    for algo, v in (integ.get("comparison") or {}).items():
        hash_rows.append({"algo": algo, "stored": v["stored"], "computed": v["computed"], "ok": "✅ مطابق" if v["match"] else "❌ غير مطابق"})
    if not hash_rows:
        hash_rows = [{"algo": k, "stored": "—", "computed": v, "ok": "—"} for k, v in (integ.get("computed") or {}).items()]

    sus_rows = "".join(
        f"<tr><td>{_pill(r['risk'])}</td><td class='ltr'>{_e(r['path'])}</td><td>{'نعم' if r['deleted'] else ''}</td><td>{_e(r['reasons'])}</td></tr>"
        for r in f["top_suspicious"])
    sus_tbl = f"<table><tr><th>الخطورة</th><th>المسار</th><th>محذوف</th><th>الأسباب</th></tr>{sus_rows}</table>" if sus_rows else '<p class="muted">لا توجد ملفات مشبوهة.</p>'

    tl_rows = []
    if not tl.empty:
        sel = tl[(tl["risk"] > 0) | (tl["source"] != "نظام الملفات")].tail(300)
        tl_rows = [{"time": t.strftime("%Y-%m-%d %H:%M:%S"), "source": s, "event": e, "detail": d} for t, s, e, d in
                   sel[["time", "source", "event", "detail"]].itertuples(index=False)]

    gps = [e for e in art.get("exif", []) if e.get("lat") is not None]
    for g in gps:
        g["map"] = f"{g['lat']}, {g['lon']}"
    osd = f["system"].get("os") or {}
    hdr = img.get("headers") or {}

    body = f"""
<main>
<h1>تقرير التحقيق الجنائي الرقمي</h1>
<p class="muted">الدليل: <code>{_e(os.path.basename(img['path']))}</code> — تاريخ التحليل: {_e(f.get('analyzed_at'))} — مدة التحليل: {_e(f.get('analysis_seconds'))} ثانية</p>

<h2>1. ملخص القضية</h2>
<div class="card"><pre>{_e(f.get('narrative'))}</pre></div>
<div class="grid">
<div class="stat"><b>{c['files']:,}</b><span>ملف</span></div><div class="stat"><b>{c['deleted']:,}</b><span>محذوف</span></div>
<div class="stat"><b>{c['suspicious']}</b><span>مشبوه</span></div><div class="stat"><b>{c['high_risk']}</b><span>خطورة عالية</span></div>
<div class="stat"><b>{c['disguised_exec']}</b><span>برنامج متخفّي</span></div><div class="stat"><b>{len(f['usb'])}</b><span>جهاز USB</span></div>
</div>

<h2>2. سلامة الدليل (Chain of Custody)</h2>
{_table([{"k": k, "v": v} for k, v in hdr.items()], [("k", "حقل"), ("v", "القيمة")]) if hdr else ''}
<p>نوع الصورة: {_e(img['kind'])} — الحجم: {img['size'] / 1024**3:.2f} GB — عدد المقاطع: {len(img['segments'])} — حجم القطاع: {img['sector_size']}</p>
{_table(hash_rows, [("algo", "الخوارزمية"), ("stored", "البصمة المخزّنة"), ("computed", "البصمة المحسوبة"), ("ok", "النتيجة")], ltr=("stored", "computed"))}

<h2>3. معلومات النظام</h2>
{_table([
    {"k": "اسم الجهاز", "v": f['system'].get('computer')}, {"k": "نظام التشغيل", "v": f"{osd.get('product') or ''} {osd.get('display_version') or ''} (Build {osd.get('build') or '?'})"},
    {"k": "المالك المسجّل", "v": osd.get('owner')}, {"k": "تاريخ التثبيت", "v": osd.get('install_date')},
    {"k": "المنطقة الزمنية", "v": f['system'].get('timezone')}, {"k": "الحسابات", "v": ', '.join(f['system'].get('users') or [])},
], [("k", "البند"), ("v", "القيمة")])}
<h3>الأقسام وأنظمة الملفات</h3>
{_table(img.get('partitions') or [], [("addr", "#"), ("start_sector", "بداية"), ("sectors", "عدد القطاعات"), ("description", "الوصف")])}

<h2>4. الملفات المشبوهة (تحليل الذكاء الاصطناعي)</h2>
<p class="muted">الدرجة 0–100 تجمع قواعد خبيرة قابلة للتفسير مع نموذج Isolation Forest لكشف الشذوذ.</p>
{sus_tbl}

<h2>5. أجهزة USB</h2>
{_table(f['usb'], [("friendly_name", "الاسم"), ("device", "الجهاز"), ("serial", "الرقم التسلسلي"), ("last_seen", "آخر ظهور")], ltr=("device", "serial"))}

<h2>6. برامج تعمل تلقائياً (Persistence)</h2>
{_table(f['autoruns'], [("scope", "النطاق"), ("name", "الاسم"), ("command", "الأمر")], ltr=("command",))}
{('<p>⚠️ برامج مسح آثار/تشفير: <b>' + _e(', '.join(f['anti_forensics_programs'])) + '</b></p>') if f['anti_forensics_programs'] else ''}

<h2>7. نشاط المتصفح</h2>
<h3>أكثر المواقع زيارة</h3>
{_table([{"d": d, "n": n} for d, n in f['top_domains']], [("d", "الموقع"), ("n", "عدد الزيارات")], ltr=("d",))}
<h3>التحميلات</h3>
{_table(f['downloads'], [("time", "الوقت"), ("file", "الملف"), ("url", "المصدر")], ltr=("file", "url"))}

<h2>8. صور تحتوي على موقع GPS</h2>
{_table(gps, [("path", "الصورة"), ("make", "الشركة"), ("model", "الكاميرا"), ("datetime", "وقت التصوير"), ("map", "الإحداثيات")], ltr=("path", "map"))}

<h2>9. الخط الزمني للأحداث المهمة (UTC)</h2>
{_table(tl_rows, [("time", "الوقت"), ("source", "المصدر"), ("event", "الحدث"), ("detail", "التفاصيل")], ltr=("detail",))}

<p class="muted" style="margin-top:30px">تم إنشاء هذا التقرير آلياً بواسطة منصة Forensics_Sufyan — إشراف أ. إبراهيم شريف. التحليل تم بوضع القراءة فقط ولم يتم تعديل الدليل الأصلي. النتائج المعلَّمة بالذكاء الاصطناعي مؤشرات تحتاج تحقق المحقق.</p>
</main>"""
    doc = f'<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>تقرير جنائي — {_e(os.path.basename(img["path"]))}</title><style>{CSS}</style></head><body>{body}</body></html>'
    out = os.path.join(case_dir, "report.html")
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(doc)
    return out
