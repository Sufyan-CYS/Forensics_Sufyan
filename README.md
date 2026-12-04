# Forensics_Sufyan

**AI-assisted digital forensics for E01 evidence images** — Digital Forensics course project.
**إشراف أ. إبراهيم شريف**

![Tech stack](docs/Forensics_Sufyan_TechStack.png)

## What it does
1. **Integrity** — reads E01 (libewf), recomputes MD5 / SHA-1 / SHA-256 and compares them with the hashes stored at acquisition.
2. **File systems** — partitions + NTFS / FAT / exFAT / ext via The Sleuth Kit, including **deleted & orphan files** (recoverable ones can be exported).
3. **Content analysis** — real file type from magic bytes, extension mismatch, entropy (encryption), MD5 per file.
4. **Windows artifacts** — Registry (computer, OS, users, USB history, network, installed programs, autoruns, UserAssist, RecentDocs, RunMRU, searches), Chrome/Edge/Brave/Firefox history & downloads, JPEG EXIF + GPS.
5. **AI** — Isolation Forest anomaly model + explainable expert rules → 0–100 risk score with Arabic reasons per file; unified timeline; local LLM investigator via **Ollama** (evidence never leaves the machine).
6. **Report** — printable Arabic (RTL) HTML case report.

## Install
```
pip install -r requirements.txt
cd frontend && npm install && npm run build
```
Test image (optional): `python backend/tests/make_test_image.py` → `test_data/test_disk.raw`

## Run
Double-click **`start.bat`** → opens http://localhost:8000 (landing page → *Launch Lab*). Other devices on the same Wi-Fi can open `http://<this-PC-IP>:8000`.

Put your `.E01` in the `Image` folder next to this project (`Digital Forensics\Image`) and it shows up in the lab.

Dev mode (hot reload): backend `python -m uvicorn api:app --app-dir backend --port 8000`, frontend `cd frontend && npm run dev` → http://localhost:5173.

CLI: `python backend/analyze.py path\to\disk.E01`

## Stack
Backend: Python · FastAPI · libewf-python · pytsk3 · python-registry · scikit-learn · pandas · Ollama
Frontend: React · TypeScript · Vite · Tailwind CSS · Framer Motion · Lenis

## Layout
```
backend/core/image_io.py     E01/raw opening + hash verification
backend/core/filesystem.py   partitions, file walk, deleted files, signatures, entropy
backend/core/artifacts.py    registry, browsers, EXIF
backend/core/ai.py           Isolation Forest + rules, timeline, summary, Ollama
backend/core/report.py       HTML report
backend/api.py               REST API (+ serves frontend/dist)
frontend/src/sections        landing page
frontend/src/lab             analysis dashboard
backend/tests/make_test_image.py   synthetic evidence image with planted artefacts
```
