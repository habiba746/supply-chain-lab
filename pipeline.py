"""
pipeline.py -- runs the three security gates in order and stops at the first failure.

Two stages, like a real CI/CD pipeline:

  python pipeline.py build    Gate 1 (SBOM + inventory) -> Gate 2 (vulnerability scan)
                              -> sign the release (Part 3). Produces a signed release.

  python pipeline.py deploy   Gate 3 (verify the signed release) -> start the app.

Between "build" and "deploy" the release sits somewhere (a server, a download):
that is where Part 3's tampering attack happens.

Each gate is a separate script owned by one team member. A gate PASSES when its
script exits with code 0 and BLOCKS when it exits with any other code.
A script that does not exist yet is reported as SKIPPED.
"""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PY = sys.executable  # the Python of the active virtual environment

BUILD = [
    ("Gate 1 - Inventory: generate SBOM", ["part1_inventory/generate_sbom.py"]),
    ("Gate 1 - Inventory: check",          ["part1_inventory/inventory_gate.py"]),
    ("Gate 2 - Vulnerability scan",        ["part2_scanning/scan_gate.py", "--sbom", "sbom.cdx.json"]),
    ("Gate 3 - Sign release",              ["part3_signing/sign.py"]),
]
DEPLOY = [
    ("Gate 3 - Verify release",            ["part3_signing/verify.py"]),
]

BOLD, RED, GREEN, YELLOW, RESET = "\033[1m", "\033[91m", "\033[92m", "\033[93m", "\033[0m"


def run_steps(steps):
    """Run each step in order. Return True if all passed (skipped steps count as passed)."""
    for title, args in steps:
        script = ROOT / args[0]
        print(f"\n{BOLD}>>> {title}{RESET}")
        if not script.exists():
            print(f"{YELLOW}SKIPPED{RESET} ({args[0]} not added yet)")
            continue
        result = subprocess.run([PY, str(script), *args[1:]], cwd=ROOT)
        if result.returncode != 0:
            print(f"\n{RED}{BOLD}PIPELINE STOPPED at: {title}{RESET}")
            return False
    return True


def main():
    stage = sys.argv[1] if len(sys.argv) > 1 else ""
    if stage == "build":
        ok = run_steps(BUILD)
        print(f"\n{GREEN}{BOLD}BUILD PASSED{RESET} - release is ready to deploy" if ok else "")
        sys.exit(0 if ok else 1)
    if stage == "deploy":
        if not run_steps(DEPLOY):
            sys.exit(1)
        print(f"\n{GREEN}{BOLD}ALL GATES PASSED{RESET} - starting the app (Ctrl+C to stop)\n")
        subprocess.run([PY, str(ROOT / "app/app.py")], cwd=ROOT)
        sys.exit(0)
    print("Usage: python pipeline.py build   |   python pipeline.py deploy")
    sys.exit(2)


if __name__ == "__main__":
    main()
