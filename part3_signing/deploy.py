"""
deploy.py -- Part 3 (Sign & verify), Step 5b: the deploy script.

Plain English: "deploying" here means unpacking the package into
part3_signing/deployed/ and starting the app for 3 seconds.

    python part3_signing/deploy.py --unsafe   BEFORE: deploys with NO check
    python part3_signing/deploy.py            AFTER : runs Gate 3 first, and
                                              deploys only if it passes

Usage (run from the repository root, with the part3 'venv' active).
"""
import os
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent
PACKAGE = HERE / "dist" / "myapp-1.0.0.tar.gz"
DEPLOY_DIR = HERE / "deployed"
VERIFY_GATE = HERE / "verify_gate.py"

os.system("")  # lets Windows terminals show colours
RED, GREEN, RESET = "\033[91m", "\033[92m", "\033[0m"


def app_python():
    """Python of the app environment (.venv), which has Flask installed."""
    for candidate in (REPO_ROOT / ".venv" / "Scripts" / "python.exe",
                      REPO_ROOT / ".venv" / "bin" / "python"):
        if candidate.exists():
            return str(candidate)
    return sys.executable


def deploy():
    """Unpack the package and start the app for 3 seconds."""
    DEPLOY_DIR.mkdir()
    with tarfile.open(PACKAGE) as tar:
        try:
            tar.extractall(DEPLOY_DIR, filter="data")   # safe extraction
        except TypeError:                               # older Python
            tar.extractall(DEPLOY_DIR)
    print("[deploy] package unpacked to", DEPLOY_DIR.relative_to(REPO_ROOT))
    print("[deploy] starting the app for 3 seconds (demo) ...")
    try:
        subprocess.run([app_python(), "app.py"], cwd=DEPLOY_DIR / "myapp", timeout=3)
    except subprocess.TimeoutExpired:
        print("[deploy] the app was running; stopped after 3 seconds")

    # Did the attacker's code run on the "server"?
    marker = DEPLOY_DIR / "myapp" / "ATTACKER_WAS_HERE.txt"
    if marker.exists():
        print(f"{RED}[deploy] WARNING: ATTACKER_WAS_HERE.txt exists -> "
              f"malicious code ran on the server{RESET}")
    else:
        print(f"{GREEN}[deploy] deployed OK: no sign of tampering{RESET}")


def main():
    # Start every attempt from an empty target, so old deploys cannot confuse the demo.
    if DEPLOY_DIR.exists():
        shutil.rmtree(DEPLOY_DIR)

    if "--unsafe" in sys.argv:
        print("[deploy] UNSAFE mode: no verification before deploying")
    else:
        print("[deploy] running Gate 3 (signature & provenance) first ...")
        result = subprocess.run([sys.executable, str(VERIFY_GATE)])
        if result.returncode != 0:
            print(f"{RED}[deploy] ABORTED: the gate blocked it, nothing was deployed{RESET}")
            sys.exit(1)
    deploy()


if __name__ == "__main__":
    main()