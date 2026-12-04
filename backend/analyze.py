"""Command-line analysis:  python analyze.py <image.E01> [--no-hash]"""
import argparse
import os
import sys

from core import pipeline

if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description="Forensics_Sufyan — AI-assisted E01 triage")
    ap.add_argument("image")
    ap.add_argument("--no-hash", action="store_true", help="skip full-image hash verification")
    a = ap.parse_args()
    out = pipeline.run(a.image, verify_hash=not a.no_hash)
    print("Report:", os.path.join(out, "report.html"))
