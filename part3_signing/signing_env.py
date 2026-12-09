"""
signing_env.py -- Part 3 helper shared by sign.py and verify.py.

Plain English: the team pipeline runs every gate with the Python of the app
environment (.venv). The signing tools need the 'cryptography' library, which
lives in their OWN environment (part3_signing/venv) so it never shows up in the
app's SBOM. This helper finds that environment's Python and runs a script
with it, so the pipeline does not need to know about the second environment.
"""
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent


def signing_python():
    """Python of part3_signing/venv if it exists, otherwise the current Python."""
    for candidate in (HERE / "venv" / "Scripts" / "python.exe",   # Windows
                      HERE / "venv" / "bin" / "python"):          # macOS / Linux
        if candidate.exists():
            return str(candidate)
    return sys.executable


def run_script(script_name):
    """Run one Part 3 script with the signing Python. Return its exit code."""
    python = signing_python()

    # Friendly check: is the 'cryptography' library available there?
    probe = subprocess.run([python, "-c", "import cryptography"], capture_output=True)
    if probe.returncode != 0:
        print("[part3] the 'cryptography' library is missing.")
        print("[part3] set up the signing environment first (see part3_signing/README.md):")
        print("[part3]   py -3.12 -m venv part3_signing/venv   (Windows)")
        print("[part3]   part3_signing/venv/Scripts/python -m pip install -r part3_signing/requirements.txt")
        return 1

    return subprocess.run([python, str(HERE / script_name)], cwd=REPO_ROOT).returncode