"""Forensics_Sufyan — REST API over the analysis engine.

Run:  python -m uvicorn api:app --app-dir backend --port 8000
The built frontend (frontend/dist) is served from / when present.
"""
from __future__ import annotations

import glob
import json
import os
import re
import string
import threading
import time
import uuid

import pandas as pd
from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from core import ai, image_io, pipeline
from core.filesystem import read_file

ROOT = pipeline.ROOT
SEARCH_DIRS = [os.path.join(ROOT, "..", "Image"), os.path.join(ROOT, "Image"), os.path.join(ROOT, "test_data")]
IMAGE_EXTS = ("E01", "e01", "Ex01", "dd", "raw", "img", "001")

app = FastAPI(title="Forensics_Sufyan API")
app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"], allow_methods=["*"], allow_headers=["*"])

_cases: dict[str, tuple] = {}
_images: dict[str, object] = {}
_jobs: dict[str, dict] = {}
_lock = threading.Lock()


def _records(df: pd.DataFrame):
    return json.loads(df.to_json(orient="records", date_format="iso", force_ascii=False))


def _case(name: str):
    if not re.fullmatch(r"[\w.-]+", name) or not os.path.isdir(os.path.join(pipeline.CASES_DIR, name)):
        raise HTTPException(404, "case not found")
    if name not in _cases:
        _cases[name] = pipeline.load_case(os.path.join(pipeline.CASES_DIR, name))
    return _cases[name]


def _img(path: str):
    if path not in _images:
        _images[path] = image_io.open_image(path)[0]
    return _images[path]


# ------------------------------------------------------------------ images & jobs
@app.get("/api/images")
def images():
    found = set()
    for d in SEARCH_DIRS:
        for ext in IMAGE_EXTS:
            found.update(os.path.normpath(p) for p in glob.glob(os.path.join(d, "**", f"*.{ext}"), recursive=True))
    return [{"path": p, "name": os.path.basename(p), "size": os.path.getsize(p)} for p in sorted(found)]


class AnalyzeReq(BaseModel):
    path: str
    verify_hash: bool = True


@app.post("/api/analyze")
def analyze(req: AnalyzeReq):
    path = req.path.strip().strip('"')
    if not os.path.isfile(path):
        raise HTTPException(400, f"الملف غير موجود: {path}")
    jid = uuid.uuid4().hex[:10]
    job = {"id": jid, "state": "running", "stage": "start", "progress": 0.0, "logs": [], "case": None, "error": None, "started": time.time()}
    _jobs[jid] = job

    def log(msg):
        job["logs"].append({"t": round(time.time() - job["started"], 1), "msg": str(msg)})

    def prog(stage, frac):
        job["stage"], job["progress"] = stage, round(float(frac), 3)

    def work():
        try:
            with _lock:
                case_dir = pipeline.run(path, verify_hash=req.verify_hash, log=log, progress=prog)
            job["case"] = os.path.basename(case_dir)
            job["state"] = "done"
        except Exception as e:  # surfaced to the UI
            job["state"], job["error"] = "error", f"{type(e).__name__}: {e}"
            log(f"خطأ: {e}")

    threading.Thread(target=work, daemon=True).start()
    return job


@app.get("/api/jobs/{jid}")
def job(jid: str):
    if jid not in _jobs:
        raise HTTPException(404)
    return _jobs[jid]


# ------------------------------------------------------------------ cases
@app.get("/api/cases")
def cases():
    out = []
    for name in pipeline.list_cases():
        try:
            with open(os.path.join(pipeline.CASES_DIR, name, "findings.json"), encoding="utf-8") as fh:
                f = json.load(fh)
            out.append({"name": name, "image": os.path.basename(f["image"]["path"]), "analyzed_at": f.get("analyzed_at"), "counts": f["counts"]})
        except Exception:
            continue
    return out


@app.get("/api/cases/{name}")
def case(name: str):
    df, tl, art, F = _case(name)
    files = df[~df["is_dir"]]
    sig = files["signature"].fillna("Unknown").value_counts().head(10)
    risk_bins = pd.cut(files["risk"], [-1, 0, 39, 69, 100], labels=["clean", "low", "medium", "high"]).value_counts()
    return {
        "name": name, "findings": F,
        "charts": {"signatures": [{"label": k, "value": int(v)} for k, v in sig.items()],
                   "risk": {k: int(v) for k, v in risk_bins.items()}},
        "artifacts": {
            "system": art.get("system", {}), "software": art.get("software", {}), "users": art.get("users", []),
            "user_activity": art.get("user_activity", []), "downloads": art.get("downloads", []),
            "visits": art.get("visits", [])[:2000], "exif": art.get("exif", []), "errors": art.get("errors", []),
        },
    }


@app.get("/api/cases/{name}/files")
def case_files(name: str, q: str = "", deleted: bool = False, min_risk: int = 0, signature: str = "",
               mismatch: bool = False, images_only: bool = False, sort: str = "risk", limit: int = Query(200, le=5000), offset: int = 0):
    df, *_ = _case(name)
    f = df[~df["is_dir"]]
    if q:
        f = f[f["path"].str.contains(q, case=False, regex=False)]
    if deleted:
        f = f[f["deleted"]]
    if min_risk:
        f = f[f["risk"] >= min_risk]
    if signature:
        f = f[f["signature"] == signature]
    if mismatch:
        f = f[f["ext_mismatch"] == True]  # noqa: E712
    if images_only:
        f = f[f["signature"].isin(["JPEG image", "PNG image", "GIF image"]) & f["recoverable"].fillna(False).astype(bool)]
    if sort in f:
        f = f.sort_values(sort, ascending=sort in ("path", "name"))
    cols = [c for c in ["partition", "inode", "path", "name", "size", "deleted", "recoverable", "signature", "entropy",
                        "ext_mismatch", "md5", "mtime", "atime", "crtime", "risk", "anomaly", "reasons"] if c in f]
    page = f.iloc[offset: offset + limit][cols]
    return {"total": int(len(f)), "rows": _records(page)}


def _locate(name, partition, inode):
    df, _, _, F = _case(name)
    m = df[(df["partition"] == partition) & (df["inode"] == inode)]
    if m.empty:
        raise HTTPException(404, "file not found")
    return m.iloc[0], F["image"]["path"]


@app.get("/api/cases/{name}/file/{partition}/{inode}")
def file_content(name: str, partition: str, inode: int, download: bool = False):
    r, img_path = _locate(name, partition, inode)
    if not r.get("recoverable", True):
        raise HTTPException(410, "content overwritten")
    data = read_file(_img(img_path), int(r["fs_offset"]), inode, max_bytes=512 * 1024 * 1024)
    sig = r.get("signature") if isinstance(r.get("signature"), str) else ""
    mime = {"JPEG image": "image/jpeg", "PNG image": "image/png", "GIF image": "image/gif", "PDF document": "application/pdf"}.get(sig, "application/octet-stream")
    headers = {"Content-Disposition": f'attachment; filename="{re.sub(r"[^\w.-]", "_", r["name"])}"'} if download else {}
    return Response(data, media_type=mime if not download else "application/octet-stream", headers=headers)


@app.get("/api/cases/{name}/preview/{partition}/{inode}")
def preview(name: str, partition: str, inode: int):
    r, img_path = _locate(name, partition, inode)
    if not r.get("recoverable", True):
        return {"kind": "none", "text": "محتوى هذا الملف غير قابل للاسترجاع (أُعيد استخدام البيانات)."}
    data = read_file(_img(img_path), int(r["fs_offset"]), inode, max_bytes=64 * 1024)
    sig = r.get("signature") if isinstance(r.get("signature"), str) else ""
    if sig in ("JPEG image", "PNG image", "GIF image"):
        return {"kind": "image"}
    try:
        return {"kind": "text", "text": data[:6000].decode("utf-8")}
    except UnicodeDecodeError:
        lines = []
        for i in range(0, min(len(data), 1024), 16):
            ch = data[i:i + 16]
            asc = "".join(chr(b) if 32 <= b < 127 and chr(b) in string.printable else "." for b in ch)
            lines.append(f"{i:08x}  {ch.hex(' '):<48}  {asc}")
        return {"kind": "hex", "text": "\n".join(lines)}


@app.get("/api/cases/{name}/timeline")
def timeline(name: str, source: str = "", important: bool = True, limit: int = Query(1500, le=20000)):
    _, tl, _, _ = _case(name)
    if tl.empty:
        return {"events": [], "histogram": [], "sources": []}
    t = tl[(tl["time"].dt.year >= 1995) & (tl["time"].dt.year <= pd.Timestamp.now().year + 1)]
    sources = sorted(t["source"].unique().tolist())
    if source:
        t = t[t["source"] == source]
    hist = t.groupby([t["time"].dt.strftime("%Y-%m-%d"), "source"]).size().reset_index(name="n")
    hist.columns = ["day", "source", "n"]
    if important:
        t = t[(t["risk"] > 0) | (t["source"] != "نظام الملفات")]
    ev = t.sort_values("time", ascending=False).head(limit).copy()
    ev["time"] = ev["time"].dt.strftime("%Y-%m-%d %H:%M:%S")
    return {"events": _records(ev), "histogram": _records(hist), "sources": sources}


@app.get("/api/cases/{name}/report", response_class=HTMLResponse)
def report(name: str, download: bool = False):
    _case(name)
    path = os.path.join(pipeline.CASES_DIR, name, "report.html")
    if download:
        return FileResponse(path, filename=f"report_{name}.html", media_type="text/html")
    with open(path, encoding="utf-8") as fh:
        return fh.read()


# ------------------------------------------------------------------ assistant
@app.get("/api/llm/models")
def models():
    return ai.ollama_models()


class ChatReq(BaseModel):
    model: str
    messages: list[dict]


@app.post("/api/cases/{name}/chat")
def chat(name: str, req: ChatReq):
    df, _, _, F = _case(name)
    if not req.messages or req.messages[-1].get("role") != "user":
        raise HTTPException(400, "last message must be from the user")
    question = req.messages[-1]["content"]
    words = [w for w in re.split(r"[\s؟?,.]+", question) if len(w) > 3 and w.isascii()]
    extra = ""
    if words:
        files = df[~df["is_dir"]]
        hits = files[files["path"].str.contains("|".join(map(re.escape, words)), case=False)]
        extra = hits.sort_values("risk", ascending=False).head(40)[["path", "risk", "deleted", "reasons"]].to_csv(index=False)
    try:
        answer = ai.ask_llm(req.model, question, F, extra, history=req.messages[:-1][-6:])
    except Exception as e:
        raise HTTPException(502, f"Ollama: {e}")
    return {"answer": answer}


# ------------------------------------------------------------------ frontend
DIST = os.path.join(ROOT, "frontend", "dist")
if os.path.isdir(DIST):
    app.mount("/", StaticFiles(directory=DIST, html=True), name="frontend")
