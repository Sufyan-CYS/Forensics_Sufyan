"""Opening forensic images (E01/Ex01 via libewf, raw/dd via TSK) and verifying integrity."""
from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass, field

import pyewf
import pytsk3

EWF_EXTS = {".e01", ".ex01", ".s01", ".l01", ".lx01"}
RAW_EXTS = {".dd", ".raw", ".img", ".bin", ".001"}


class EWFImgInfo(pytsk3.Img_Info):
    """Lets The Sleuth Kit read through an EWF (E01) handle."""

    def __init__(self, ewf_handle):
        self._ewf = ewf_handle
        super().__init__(url="", type=pytsk3.TSK_IMG_TYPE_EXTERNAL)

    def close(self):
        self._ewf.close()

    def read(self, offset, size):
        self._ewf.seek(offset)
        return self._ewf.read(size)

    def get_size(self):
        return self._ewf.get_media_size()


@dataclass
class ImageInfo:
    path: str
    kind: str                      # "EWF" or "RAW"
    segments: list[str]
    size: int
    sector_size: int = 512
    headers: dict = field(default_factory=dict)       # case number, examiner, notes...
    stored_hashes: dict = field(default_factory=dict)  # hashes written by the acquisition tool


def open_image(path: str):
    """Returns (pytsk3 image object, ImageInfo)."""
    ext = os.path.splitext(path)[1].lower()
    if ext in EWF_EXTS:
        segments = pyewf.glob(path)
        handle = pyewf.handle()
        handle.open(segments)
        img = EWFImgInfo(handle)
        info = ImageInfo(path=path, kind="EWF", segments=list(segments), size=handle.get_media_size())
        try:
            info.sector_size = handle.get_bytes_per_sector()
        except Exception:
            pass
        try:
            info.headers = {k: v for k, v in (handle.get_header_values() or {}).items() if v}
        except Exception:
            pass
        try:
            info.stored_hashes = {k.upper(): v.lower() for k, v in (handle.get_hash_values() or {}).items() if v}
        except Exception:
            pass
        return img, info

    img = pytsk3.Img_Info(path)
    info = ImageInfo(path=path, kind="RAW", segments=[path], size=img.get_size())
    return img, info


def compute_hashes(img, size: int, progress=None, chunk: int = 8 * 1024 * 1024) -> dict:
    """Hashes the full media (acquired data, not the container) with MD5 + SHA1 + SHA256."""
    md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    offset = 0
    while offset < size:
        data = img.read(offset, min(chunk, size - offset))
        if not data:
            break
        md5.update(data)
        sha1.update(data)
        sha256.update(data)
        offset += len(data)
        if progress:
            progress(offset / size)
    return {"MD5": md5.hexdigest(), "SHA1": sha1.hexdigest(), "SHA256": sha256.hexdigest()}


def verify(info: ImageInfo, computed: dict) -> dict:
    """Compares computed hashes with the ones stored inside the E01."""
    result = {}
    for algo, stored in info.stored_hashes.items():
        if algo in computed:
            result[algo] = {"stored": stored, "computed": computed[algo], "match": stored == computed[algo]}
    return result
