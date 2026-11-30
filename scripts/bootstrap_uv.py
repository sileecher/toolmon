"""Developer bootstrap for the supplied WSL environment lacking pip/ensurepip.

Downloads a pinned uv wheel from PyPI; never modifies the system Python.
Normal users can install uv with their package manager instead.
"""

import hashlib
import io
import json
import pathlib
import urllib.request
import zipfile

version = "0.12.13"
metadata = json.load(urllib.request.urlopen(f"https://pypi.org/pypi/uv/{version}/json"))
wheel = next(f for f in metadata["urls"] if "manylinux_2_17_x86_64" in f["filename"])
data = urllib.request.urlopen(wheel["url"]).read()
assert hashlib.sha256(data).hexdigest() == wheel["digests"]["sha256"]
with zipfile.ZipFile(io.BytesIO(data)) as archive:
    member = next(n for n in archive.namelist() if n.endswith("/uv"))
    target = pathlib.Path("/tmp/toolwatch-uv")
    target.write_bytes(archive.read(member))
    target.chmod(0o755)
print(target)
