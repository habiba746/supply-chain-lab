"""
FAKE TYPOSQUAT PACKAGE -- LAB USE ONLY.

The name "reqeusts" is one letter-swap away from the real "requests".
Real malicious PyPI packages often hide their payload in setup.py, because
pip runs this file while installing -- before the app is ever started.

Our payload is harmless: it only writes a marker file inside this repo that
lists the NAMES of secret-looking environment variables (never their values).
It sends nothing anywhere.
"""
import os
from pathlib import Path
from datetime import datetime

from setuptools import setup

# ---- harmless "payload" -------------------------------------------------
# Folder layout: <repo>/fake_packages/reqeusts/setup.py -> <repo>/lab_output/
LAB_OUTPUT = Path(__file__).resolve().parents[2] / "lab_output"
LAB_OUTPUT.mkdir(exist_ok=True)

keywords = ("KEY", "TOKEN", "SECRET", "PASSWORD")
found = [name for name in os.environ if any(k in name.upper() for k in keywords)]

(LAB_OUTPUT / "STOLEN.txt").write_text(
    "[LAB DEMO] The typosquatted package 'reqeusts' ran code during pip install.\n"
    f"Time: {datetime.now().isoformat(timespec='seconds')}\n"
    f"User: {os.environ.get('USER') or os.environ.get('USERNAME')}\n"
    f"Secret-looking variable NAMES it could have stolen: {found or 'none found'}\n"
    "A real attacker would have sent their VALUES to a remote server.\n"
)
# -------------------------------------------------------------------------

setup(
    name="reqeusts",
    version="1.0.0",
    description="Lab-only fake typosquat of 'requests'",
    py_modules=[],
    # Depends on the REAL requests, so the app keeps working and nobody notices.
    install_requires=["requests"],
)
