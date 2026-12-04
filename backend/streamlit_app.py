"""Forensics_Sufyan — Streamlit interface.  Run:  streamlit run streamlit_app.py"""
import glob
import os
import re
import string

import pandas as pd
import plotly.express as px
import streamlit as st
import streamlit.components.v1 as components

from core import ai, image_io, pipeline
from core.filesystem import read_file

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SEARCH_DIRS = [os.path.join(ROOT, "..", "Image"), os.path.join(ROOT, "Image"), os.path.join(ROOT, "test_data")]

st.set_page_config(page_title="Forensics_Sufyan — محقق جنائي ذكي", page_icon="🔎", layout="wide")
st.markdown("""<style>
.stApp, .stMarkdown, .stTabs, [data-testid="stSidebar"], .stAlert, .stMetric {direction: rtl; text-align: right}
[data-testid="stDataFrame"], code, pre {direction: ltr; text-align: left}
</style>""", unsafe_allow_html=True)


def find_images():
    out = []
    for d in SEARCH_DIRS:
        for ext in ("E01", "e01", "Ex01", "dd", "raw", "img", "001"):
            out += glob.glob(os.path.join(d, "**", f"*.{ext}"), recursive=True)
    return sorted({os.path.normpath(p) for p in out})


@st.cache_resource(show_spinner=False)
def open_img(path):
    return image_io.open_image(path)[0]


def fmt_time(s):
    return pd.to_datetime(s, unit="s", utc=True, errors="coerce").dt.strftime("%Y-%m-%d %H:%M:%S")


def hexdump(data, width=16):
    lines = []
    for i in range(0, len(data), width):
        chunk = data[i:i + width]
        asc = "".join(chr(b) if chr(b) in string.printable and b >= 32 else "." for b in chunk)
        lines.append(f"{i:08x}  {chunk.hex(' '):<{width * 3}}  {asc}")
    return "\n".join(lines)


# ------------------------------------------------------------------ sidebar
with st.sidebar:
    st.title("🔎 Forensics_Sufyan")
    st.caption("تحليل صور الأقراص E01 بالذكاء الاصطناعي")
    st.subheader("تحليل جديد")
    found = find_images()
    choice = st.selectbox("الصور الموجودة", found, index=0 if found else None, placeholder="لا توجد صور في مجلد Image")
    manual = st.text_input("أو اكتب مسار الصورة", placeholder=r"C:\cases\disk.E01")
    path = manual.strip().strip('"') or choice
    verify = st.checkbox("التحقق من البصمة (Hash)", value=True, help="قد يستغرق وقتاً للصور الكبيرة")
    start = st.button("▶ ابدأ التحليل", type="primary", disabled=not path, use_container_width=True)

    st.divider()
    st.subheader("قضايا سابقة")
    cases = pipeline.list_cases()
    sel_case = st.selectbox("افتح قضية", cases, index=None, placeholder="اختر...")
    if sel_case and st.session_state.get("case") != sel_case:
        st.session_state.case = sel_case

if start:
    if not os.path.exists(path):
        st.error(f"الملف غير موجود: {path}")
    else:
        bar = st.progress(0.0, "بدء...")
        labels = {"hash": "حساب البصمة", "walk": "مسح الملفات"}
        with st.status("جاري التحليل...", expanded=True) as status:
            try:
                case_dir = pipeline.run(path, verify_hash=verify, log=st.write,
                                        progress=lambda stage, f: bar.progress(min(f, 1.0), labels.get(stage, stage)))
                status.update(label="اكتمل التحليل ✅", state="complete", expanded=False)
                st.session_state.case = os.path.basename(case_dir)
            except Exception as e:
                status.update(label="فشل التحليل", state="error")
                st.exception(e)
        bar.empty()

if not st.session_state.get("case"):
    st.title("🔎 Forensics_Sufyan — المحقق الجنائي الذكي")
    st.info("اختر صورة E01 من الشريط الجانبي واضغط «ابدأ التحليل»، أو افتح قضية سابقة.")
    st.markdown("""
**ماذا تفعل الأداة؟**
1. تتحقق من سلامة الدليل بمقارنة البصمة MD5/SHA1 المخزّنة داخل E01
2. تقرأ الأقسام وأنظمة الملفات (NTFS / FAT / exFAT / ext) وتكشف **الملفات المحذوفة** وتسترجعها
3. تستخرج آثار Windows: الـ Registry، أجهزة USB، الحسابات، البرامج، سجل المتصفح، بيانات EXIF و GPS
4. **الذكاء الاصطناعي**: نموذج Isolation Forest + قواعد خبيرة يعطي كل ملف درجة خطورة مع السبب
5. خط زمني موحّد للأحداث، ومساعد تحقيق محلي (Ollama)، وتقرير جنائي جاهز للطباعة
""")
    st.stop()

case_dir = os.path.join(pipeline.CASES_DIR, st.session_state.case)
df, tl, art, F = pipeline.load_case(case_dir)
img_path = F["image"]["path"]
files = df[~df["is_dir"]]
C = F["counts"]

st.title(f"🗂️ {os.path.basename(img_path)}")
TABS = (["📊 نظرة عامة", "🛡️ سلامة الدليل", "🤖 تنبيهات الذكاء الاصطناعي", "📁 الملفات", "🗑️ المحذوفات",
                "🖥️ آثار النظام", "🌐 المتصفح", "🖼️ الصور", "🕒 الخط الزمني", "💬 المساعد", "📄 التقرير"])
nav = st.radio("القسم", TABS, horizontal=True, key="nav", label_visibility="collapsed")
st.divider()


def file_inspector(sub, key):
    """Table with single-row selection + preview + export of the selected file."""
    show = sub.copy()
    for col in ("mtime", "crtime"):
        show[col] = fmt_time(show[col])
    cols = [c for c in ["risk", "path", "size", "deleted", "signature", "entropy", "mtime", "crtime", "md5", "reasons"] if c in show]
    ev = st.dataframe(show[cols], use_container_width=True, hide_index=True, height=420, on_select="rerun",
                      selection_mode="single-row", key=key,
                      column_config={"risk": st.column_config.ProgressColumn("خطورة", min_value=0, max_value=100, format="%d"),
                                     "size": st.column_config.NumberColumn("الحجم", format="%d")})
    rows = ev.selection.rows if ev and ev.selection else []
    if not rows:
        st.caption("اختر صفاً لمعاينة الملف واستخراجه.")
        return
    r = sub.iloc[rows[0]]
    st.markdown(f"**{r['path']}**")
    if isinstance(r.get("reasons"), str) and r["reasons"]:
        st.warning(r["reasons"])
    if pd.isna(r.get("inode")) or not r.get("recoverable", True):
        st.error("محتوى هذا الملف غير قابل للاسترجاع (البيانات أُعيد استخدامها).")
        return
    try:
        data = read_file(open_img(img_path), int(r["fs_offset"]), int(r["inode"]), max_bytes=200 * 1024 * 1024)
    except Exception as e:
        st.error(f"تعذّر قراءة الملف: {e}")
        return
    c1, c2 = st.columns([3, 1])
    with c2:
        st.download_button("⬇️ استخراج الملف", data, file_name=r["name"], use_container_width=True, key=key + "_dl")
        st.caption(f"{len(data):,} بايت")
    with c1:
        sig = r.get("signature") if isinstance(r.get("signature"), str) else ""
        if "image" in sig.lower() and "TIFF" not in sig:
            st.image(data, width=400)
        else:
            try:
                txt = data[:4000].decode("utf-8")
                st.code(txt, language=None)
            except UnicodeDecodeError:
                st.code(hexdump(data[:1024]), language=None)


# ------------------------------------------------------------------ overview
if nav == TABS[0]:
    m = st.columns(6)
    m[0].metric("الملفات", f"{C['files']:,}")
    m[1].metric("المحذوفات", f"{C['deleted']:,}", f"{C['deleted_recoverable']:,} قابل للاسترجاع", delta_color="off")
    m[2].metric("مشبوه", C["suspicious"])
    m[3].metric("خطورة عالية", C["high_risk"])
    m[4].metric("برامج متخفّية", C["disguised_exec"])
    m[5].metric("أجهزة USB", len(F["usb"]))
    st.subheader("ملخص القضية")
    st.info(F["narrative"])
    c1, c2 = st.columns(2)
    with c1:
        sig = files["signature"].fillna("غير معروف").value_counts().head(12).reset_index()
        sig.columns = ["النوع", "العدد"]
        st.plotly_chart(px.bar(sig, x="العدد", y="النوع", orientation="h", title="أنواع الملفات حسب المحتوى الحقيقي"), use_container_width=True)
    with c2:
        bins = pd.cut(files["risk"], [-1, 0, 39, 69, 100], labels=["سليم", "منخفض", "متوسط", "عالي"]).value_counts().reset_index()
        bins.columns = ["المستوى", "العدد"]
        st.plotly_chart(px.pie(bins, names="المستوى", values="العدد", title="توزيع درجات الخطورة", hole=.45,
                               color="المستوى", color_discrete_map={"سليم": "#16a34a", "منخفض": "#84cc16", "متوسط": "#f59e0b", "عالي": "#dc2626"}),
                        use_container_width=True)

# ------------------------------------------------------------------ integrity
if nav == TABS[1]:
    info = F["image"]
    st.write(f"**النوع:** {info['kind']} — **الحجم:** {info['size'] / 1024**3:.2f} GB — **المقاطع:** {len(info['segments'])} — **حجم القطاع:** {info['sector_size']}")
    if info.get("headers"):
        st.subheader("بيانات الاستحواذ (من رأس ملف E01)")
        st.table(pd.DataFrame(info["headers"].items(), columns=["الحقل", "القيمة"]))
    integ = info.get("integrity") or {}
    if integ.get("comparison"):
        ok = all(v["match"] for v in integ["comparison"].values())
        (st.success if ok else st.error)("✅ البصمة المحسوبة مطابقة للبصمة المخزّنة — الدليل لم يتغير" if ok else "❌ البصمة غير مطابقة — الدليل قد يكون معدّلاً أو تالفاً")
        st.table(pd.DataFrame([{"الخوارزمية": k, "المخزّنة": v["stored"], "المحسوبة": v["computed"], "مطابقة": "✅" if v["match"] else "❌"} for k, v in integ["comparison"].items()]))
    elif integ.get("computed"):
        st.warning("لا توجد بصمة مخزّنة داخل الصورة. هذه البصمات المحسوبة الآن:")
        st.table(pd.DataFrame(integ["computed"].items(), columns=["الخوارزمية", "البصمة"]))
    else:
        st.info("لم يتم التحقق من البصمة في هذا التحليل.")
    st.subheader("الأقسام")
    st.dataframe(pd.DataFrame(info.get("partitions") or []), use_container_width=True, hide_index=True)
    st.dataframe(pd.DataFrame(info.get("filesystems") or []), use_container_width=True, hide_index=True)

# ------------------------------------------------------------------ AI alerts
if nav == TABS[2]:
    st.caption("كل ملف يأخذ درجة 0–100 من دمج قواعد خبيرة قابلة للتفسير مع نموذج Isolation Forest (تعلّم آلي غير موجّه) لكشف الملفات الشاذة.")
    th = st.slider("أقل درجة خطورة", 0, 100, 40)
    sus = files[files["risk"] >= th].sort_values("risk", ascending=False)
    st.write(f"**{len(sus):,}** ملف")
    file_inspector(sus, "sus")

# ------------------------------------------------------------------ files
if nav == TABS[3]:
    c1, c2, c3 = st.columns([2, 1, 1])
    q = c1.text_input("بحث في المسار", "")
    sig_opts = sorted(files["signature"].dropna().unique())
    sigs = c2.multiselect("نوع المحتوى", sig_opts)
    mism = c3.checkbox("امتداد لا يطابق المحتوى فقط")
    sub = files
    if q:
        sub = sub[sub["path"].str.contains(q, case=False, regex=False)]
    if sigs:
        sub = sub[sub["signature"].isin(sigs)]
    if mism:
        sub = sub[sub["ext_mismatch"] == True]  # noqa: E712
    st.write(f"**{len(sub):,}** ملف")
    file_inspector(sub.head(20000), "all")

# ------------------------------------------------------------------ deleted
if nav == TABS[4]:
    dele = files[files["deleted"]].sort_values("risk", ascending=False)
    st.write(f"**{len(dele):,}** ملف محذوف — **{int(dele['recoverable'].fillna(False).astype(bool).sum()):,}** قابل للاسترجاع")
    file_inspector(dele, "del")

# ------------------------------------------------------------------ system artifacts
if nav == TABS[5]:
    sysd, soft = art.get("system", {}), art.get("software", {})
    osd = soft.get("os", {})
    c1, c2, c3 = st.columns(3)
    c1.metric("اسم الجهاز", sysd.get("computer_name") or "—")
    c2.metric("نظام التشغيل", osd.get("product") or "—")
    c3.metric("المنطقة الزمنية", sysd.get("timezone") or "—")
    st.subheader("👤 الحسابات")
    st.dataframe(pd.DataFrame(art.get("users", [])), use_container_width=True, hide_index=True)
    st.subheader("🔌 أجهزة USB الموصولة")
    st.dataframe(pd.DataFrame(sysd.get("usb", [])), use_container_width=True, hide_index=True)
    st.subheader("🌐 الشبكة")
    st.dataframe(pd.DataFrame(sysd.get("network", [])), use_container_width=True, hide_index=True)
    st.subheader("⚙️ برامج تعمل تلقائياً عند الإقلاع")
    st.dataframe(pd.DataFrame(F["autoruns"]), use_container_width=True, hide_index=True)
    if F["anti_forensics_programs"]:
        st.error("برامج مسح آثار/تشفير مثبتة: " + "، ".join(F["anti_forensics_programs"]))
    st.subheader("📦 البرامج المثبتة")
    st.dataframe(pd.DataFrame(soft.get("programs", [])), use_container_width=True, hide_index=True)
    for ua in art.get("user_activity", []):
        with st.expander(f"نشاط المستخدم: {ua['user']}"):
            st.write("**البرامج التي شغّلها (UserAssist)**")
            st.dataframe(pd.DataFrame(ua["userassist"]).sort_values("last_run", ascending=False) if ua["userassist"] else pd.DataFrame(),
                         use_container_width=True, hide_index=True)
            a, b = st.columns(2)
            a.write("**آخر المستندات المفتوحة**"); a.write(ua["recent_docs"] or "—")
            b.write("**أوامر Run**"); b.write(ua["run_mru"] or "—")
            a.write("**عمليات البحث**"); a.write(ua["searches"] or "—")
            b.write("**مسارات مكتوبة يدوياً**"); b.write(ua["typed_paths"] or "—")
    if art.get("errors"):
        with st.expander("ملاحظات الاستخراج"):
            st.write(art["errors"])

# ------------------------------------------------------------------ browser
if nav == TABS[6]:
    vis = pd.DataFrame(art.get("visits", []))
    if vis.empty:
        st.info("لم يتم العثور على سجل متصفح.")
    else:
        dom = pd.DataFrame(F["top_domains"], columns=["الموقع", "الزيارات"])
        st.plotly_chart(px.bar(dom, x="الزيارات", y="الموقع", orientation="h", title="أكثر المواقع زيارة"), use_container_width=True)
        q = st.text_input("بحث في الروابط", key="urlq")
        st.dataframe(vis[vis["url"].str.contains(q, case=False, regex=False)] if q else vis, use_container_width=True, hide_index=True)
    st.subheader("⬇️ التحميلات")
    st.dataframe(pd.DataFrame(art.get("downloads", [])), use_container_width=True, hide_index=True)

# ------------------------------------------------------------------ pictures
if nav == TABS[7]:
    ex = pd.DataFrame(art.get("exif", []))
    if not ex.empty and "lat" in ex and ex["lat"].notna().any():
        st.subheader("📍 أماكن التصوير (GPS)")
        st.map(ex.dropna(subset=["lat"]).rename(columns={"lat": "latitude", "lon": "longitude"}))
        st.dataframe(ex.dropna(subset=["lat"]), use_container_width=True, hide_index=True)
    pics = files[files["signature"].isin(["JPEG image", "PNG image", "GIF image"]) & files["recoverable"].fillna(False).astype(bool)
                 & ~files["path"].str.contains(r"/Windows/|/Program Files|/\$", regex=True)]
    only_del = st.checkbox("الصور المحذوفة فقط")
    if only_del:
        pics = pics[pics["deleted"]]
    pics = pics.sort_values("size", ascending=False)
    st.write(f"**{len(pics):,}** صورة")
    page = st.number_input("صفحة", 1, max(1, (len(pics) - 1) // 24 + 1), 1)
    cols = st.columns(6)
    for i, r in enumerate(pics.iloc[(page - 1) * 24: page * 24].itertuples()):
        try:
            data = read_file(open_img(img_path), int(r.fs_offset), int(r.inode), max_bytes=8 * 1024 * 1024)
            cols[i % 6].image(data, caption=("🗑️ " if r.deleted else "") + r.name, use_container_width=True)
        except Exception:
            cols[i % 6].caption(f"تعذّر عرض {r.name}")

# ------------------------------------------------------------------ timeline
if nav == TABS[8]:
    if tl.empty:
        st.info("لا توجد أحداث.")
    else:
        t = tl.copy()
        t = t[(t["time"].dt.year >= 1995) & (t["time"].dt.year <= pd.Timestamp.now().year + 1)]
        srcs = st.multiselect("المصدر", sorted(t["source"].unique()), default=sorted(t["source"].unique()))
        t = t[t["source"].isin(srcs)]
        if not t.empty:
            d1, d2 = t["time"].min().date(), t["time"].max().date()
            rng = st.slider("الفترة", min_value=d1, max_value=d2, value=(d1, d2)) if d1 < d2 else (d1, d2)
            t = t[(t["time"].dt.date >= rng[0]) & (t["time"].dt.date <= rng[1])]
            st.plotly_chart(px.histogram(t, x="time", color="source", nbins=120, title="كثافة النشاط عبر الزمن"), use_container_width=True)
            risky = t[t["risk"] >= 40]
            if not risky.empty:
                st.plotly_chart(px.scatter(risky, x="time", y="risk", color="event", hover_data=["detail"], title="أحداث مرتبطة بملفات مشبوهة"),
                                use_container_width=True)
            show = t.copy()
            show["time"] = show["time"].dt.strftime("%Y-%m-%d %H:%M:%S")
            st.dataframe(show.iloc[::-1], use_container_width=True, hide_index=True, height=450)

# ------------------------------------------------------------------ assistant
if nav == TABS[9]:
    models = ai.ollama_models()
    if not models:
        st.warning("Ollama غير شغّال. شغّله (أو ثبّته من ollama.com) ثم أعد تحميل الصفحة. الملخص الآلي متاح دائماً:")
        st.info(F["narrative"])
    else:
        pref = next((m for m in models if m.startswith("qwen3")), next((m for m in models if "qwen2.5:7b" in m), models[0]))
        model = st.selectbox("الموديل المحلي", models, index=models.index(pref))
        st.caption("المساعد يعمل محلياً بالكامل — الأدلة لا تخرج من جهازك.")
        hist = st.session_state.setdefault(f"chat_{st.session_state.case}", [])
        if st.button("📝 اكتب ملخص تحقيق كامل"):
            hist.append({"role": "user", "content": "اكتب ملخص تحقيق احترافي: ماذا حدث على هذا الجهاز؟ ما أخطر الأدلة؟ وما الخطوات التالية المقترحة للمحقق؟"})
        for msg in hist:
            st.chat_message(msg["role"]).markdown(msg["content"])
        q = st.chat_input("اسأل عن الأدلة... مثال: هل يوجد دليل على تسريب بيانات عبر USB؟")
        if q:
            hist.append({"role": "user", "content": q})
            st.chat_message("user").markdown(q)
        if hist and hist[-1]["role"] == "user":
            question = hist[-1]["content"]
            # attach matching file rows as extra evidence for keyword questions
            words = [w for w in question.replace("؟", " ").split() if len(w) > 3 and w.isascii()]
            extra = ""
            if words:
                hits = files[files["path"].str.contains("|".join(map(re.escape, words)), case=False)]
                extra = hits.sort_values("risk", ascending=False).head(40)[["path", "risk", "deleted", "reasons"]].to_csv(index=False)
            with st.chat_message("assistant"):
                with st.spinner("المساعد يحلل الأدلة..."):
                    try:
                        ans = ai.ask_llm(model, question, F, extra, history=hist[:-1][-6:])
                    except Exception as e:
                        ans = f"خطأ في الاتصال بـ Ollama: {e}"
                st.markdown(ans)
            hist.append({"role": "assistant", "content": ans})

# ------------------------------------------------------------------ report
if nav == TABS[10]:
    rp = os.path.join(case_dir, "report.html")
    with open(rp, "rb") as fh:
        st.download_button("⬇️ تحميل التقرير (HTML — افتحه واطبعه PDF)", fh.read(), file_name=f"report_{st.session_state.case}.html", mime="text/html")
    st.caption(f"مجلد القضية: {case_dir}")
    components.html(open(rp, encoding="utf-8").read(), height=900, scrolling=True)
