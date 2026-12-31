import os
from pathlib import Path


tag = os.environ["RECON_VERSION"]
version = tag.removeprefix("v")

if not version:
    raise RuntimeError("RECON_VERSION must contain a version after the optional v prefix")

Path("version.py").write_text(f"VERSION = {version!r}\n", encoding="utf-8")
