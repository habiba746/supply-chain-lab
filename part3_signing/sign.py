"""
sign.py -- Part 3 (Sign & verify): the SIGN stage of the team pipeline.

Called by:  python pipeline.py build     (after Gate 1 and Gate 2 have passed)

What it does, in order:
  1. keygen.py         creates the Ed25519 key pair (only if there is none yet)
  2. build_package.py  builds the release package into part3_signing/dist/
  3. attest.py         writes the provenance and signs package, SBOM, provenance
Exit code 0 = release signed, anything else = failed (the pipeline stops).
"""
import sys
from pathlib import Path

from signing_env import run_script

PRIVATE_KEY = Path(__file__).resolve().parent / "keys" / "signing.key"


def main():
    print("=== Gate 3: sign the release ===")

    steps = []
    if not PRIVATE_KEY.exists():
        steps.append("keygen.py")            # first run on this laptop
    steps += ["build_package.py", "attest.py"]

    for script in steps:
        code = run_script(script)
        if code != 0:
            print(f"[sign] {script} failed, the release was NOT signed")
            sys.exit(code)

    print("[sign] release is built, described and signed (part3_signing/dist/)")


if __name__ == "__main__":
    main()