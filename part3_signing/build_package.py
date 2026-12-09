"""
build_package.py -- Part 3 (Sign & verify), Step 2: build the artifact.

Plain English: this is the "build" step. It packs the shared Flask app into one
file, part3_signing/dist/myapp-1.0.0.tar.gz. That file is the ARTIFACT that we
will sign now and verify right before deploying.

The archive is built deterministically (fixed timestamps and owners), so the
same source always gives the same SHA-256. That matters: provenance records
this hash, and any later change to the file changes the hash.

Usage (run from the repository root):
    python part3_signing/build_package.py
"""
import gzip
import hashlib
import tarfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
APP_DIR = REPO_ROOT / "app"
DIST_DIR = Path(__file__).resolve().parent / "dist"
PACKAGE = DIST_DIR / "myapp-1.0.0.tar.gz"

# The files that make up the application we ship.
APP_FILES = ["app.py", "requirements-patched.txt"]


def sha256_file(path):
    """Return the SHA-256 fingerprint of a file (read in small chunks)."""
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_package():
    DIST_DIR.mkdir(exist_ok=True)
    with open(PACKAGE, "wb") as raw:
        # mtime=0 stops gzip from storing the current time in the file.
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:
            with tarfile.open(fileobj=gz, mode="w") as tar:
                for name in APP_FILES:
                    source = APP_DIR / name
                    info = tar.gettarinfo(str(source), arcname=f"myapp/{name}")
                    # Remove everything that differs between machines.
                    info.uid = info.gid = 0
                    info.uname = info.gname = ""
                    info.mtime = 0
                    info.mode = 0o644
                    with open(source, "rb") as f:
                        tar.addfile(info, f)
    return PACKAGE


if __name__ == "__main__":
    package = build_package()
    print("[build] artifact :", package.relative_to(REPO_ROOT))
    print("[build] files    :", ", ".join(APP_FILES))
    print("[build] sha256   :", sha256_file(package))