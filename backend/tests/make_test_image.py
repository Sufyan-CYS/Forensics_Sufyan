"""Builds a small synthetic FAT16 evidence image with planted artefacts, for testing the tool.

Planted: disguised executable (.jpg), double extension (.pdf.exe), random-looking (encrypted) file,
JPEG with GPS EXIF, suspicious names, and two *deleted* files (deleted the way Windows does it:
first byte of the directory entry set to 0xE5 and the FAT chain freed, content left on disk).
"""
import io
import os
import random
import struct
import sys
import warnings

warnings.filterwarnings("ignore")
from PIL import Image  # noqa: E402
from pyfatfs.PyFat import PyFat  # noqa: E402
from pyfatfs.PyFatFS import PyFatFS  # noqa: E402

OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "..", "test_data", "test_disk.raw")
SIZE = 64 * 1024 * 1024
random.seed(1)


def build():
    os.makedirs(os.path.dirname(os.path.abspath(OUT)), exist_ok=True)
    with open(OUT, "wb") as fh:
        fh.truncate(SIZE)
    pf = PyFat()
    pf.mkfs(OUT, fat_type=16, size=SIZE, label="EVIDENCE")
    pf.close()
    f = PyFatFS(OUT)
    u = "/Users/ahmad"
    for d in ["/Users", u, f"{u}/Documents", f"{u}/Downloads", f"{u}/Pictures", f"{u}/Desktop"]:
        f.makedir(d)
    for i in range(60):
        f.writetext(f"{u}/Documents/note{i}.txt", f"meeting notes {i}\n" * random.randint(5, 200))
    exe1 = open(r"C:\Windows\System32\whoami.exe", "rb").read()
    exe2 = open(r"C:\Windows\System32\hostname.exe", "rb").read()
    f.writebytes(f"{u}/Pictures/holiday.jpg", exe1)
    f.writebytes(f"{u}/Downloads/invoice.pdf.exe", exe2)
    f.writebytes(f"{u}/Documents/budget.txt", os.urandom(300_000))
    im = Image.new("RGB", (320, 240), (30, 120, 200))
    ex = Image.Exif()
    ex[0x010F], ex[0x0110], ex[0x0132] = "Samsung", "Galaxy S21", "2025:03:14 10:22:00"
    gps = ex.get_ifd(0x8825)
    gps[1], gps[2], gps[3], gps[4] = "N", (31.0, 54.0, 10.0), "E", (35.0, 12.0, 15.0)
    b = io.BytesIO()
    im.save(b, "JPEG", exif=ex)
    f.writebytes(f"{u}/Pictures/IMG_0042.jpg", b.getvalue())
    for i in range(10):
        b = io.BytesIO()
        Image.new("RGB", (200, 150), (i * 20, 100, 50)).save(b, "PNG")
        f.writebytes(f"{u}/Pictures/pic{i}.png", b.getvalue())
    f.writetext(f"{u}/Desktop/passwords.txt", "gmail: ********\nbank: ****\n")
    f.writebytes(f"{u}/Downloads/CCLEANER.EXE", exe2)
    f.writetext(f"{u}/Documents/PLAN.TXT", "move files to usb on friday\n" * 50)
    f.close()
    windows_delete(OUT, [b"CCLEANEREXE", b"PLAN    TXT"])
    print("written", os.path.abspath(OUT))


def windows_delete(path, short_names):
    """Mark 8.3 directory entries (and their LFN entries) deleted, free their FAT chains."""
    data = bytearray(open(path, "rb").read())
    bps, spc = struct.unpack_from("<H", data, 11)[0], data[13]
    reserved, nfats, fatsz = struct.unpack_from("<H", data, 14)[0], data[16], struct.unpack_from("<H", data, 22)[0]
    fat0 = reserved * bps
    for sn in short_names:
        pos = 0
        while True:
            pos = data.find(sn, pos)
            if pos == -1:
                break
            if pos % 32 == 0 and data[pos + 11] & 0x18 == 0:  # aligned regular file entry
                cl = struct.unpack_from("<H", data, pos + 26)[0]
                data[pos] = 0xE5
                p = pos - 32
                while p >= 0 and data[p + 11] == 0x0F:     # preceding LFN entries
                    data[p] = 0xE5
                    p -= 32
                while 2 <= cl < 0xFFF8:                     # free chain in every FAT copy
                    nxt = struct.unpack_from("<H", data, fat0 + cl * 2)[0]
                    for k in range(nfats):
                        struct.pack_into("<H", data, fat0 + k * fatsz * bps + cl * 2, 0)
                    cl = nxt
            pos += 1
    open(path, "wb").write(data)
    _ = spc


if __name__ == "__main__":
    build()
