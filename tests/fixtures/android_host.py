"""Build the Android host test inputs with an API 30+ NDK clang driver."""
from pathlib import Path
import struct
import subprocess
import sys
import zipfile

compiler, directory = sys.argv[1:]
out = Path(directory)
out.mkdir(parents=True, exist_ok=True)
library = out / "libcounter.so"
subprocess.run([compiler, "-shared", "-fPIC", "-Wl,-soname,librelink-counter.so.1", "-Wl,-z,max-page-size=16384",
                Path(__file__).with_suffix(".c"), "-ldl", "-o", library], check=True)

with zipfile.ZipFile(out / "counter.apk", "w") as archive:
    entry = zipfile.ZipInfo("lib/libcounter.so")
    # The loader mmaps stored entries directly. Align the payload for 4K and 16K pages.
    padding = 16384 - (30 + len(entry.filename) + 4)
    entry.extra = struct.pack("<HH", 0xcafe, padding) + bytes(padding)
    archive.writestr(entry, library.read_bytes())
