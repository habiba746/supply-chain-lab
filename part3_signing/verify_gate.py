"""
verify_gate.py -- Part 3 (Sign & verify), Step 4: Gate 3, the verifier.

Plain English: right before deploying, this gate checks three things.
  1. SIGNATURES: the package, the SBOM and the provenance were each signed by
     the trusted builder (checked with the PUBLIC key only).
  2. HASHES: the SHA-256 of every file on disk matches the hash recorded in
     the (trusted) provenance. A tampered file has a different hash.
  3. BUILDER: the provenance says the trusted builder made the package.
If anything fails the gate exits with code 1 and the deploy is blocked.
Exit code 0 = PASS, 1 = BLOCKED, so it chains with && like the other gates.

Usage (run from the repository root, with the part3 'venv' active):
    python part3_signing/verify_gate.py
"""
import base64
import hashlib
import json
import os
import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent
DIST_DIR = HERE / "dist"

PUBLIC_KEY_FILE = HERE / "keys" / "signing.pub"
PACKAGE = DIST_DIR / "myapp-1.0.0.tar.gz"
SBOM = REPO_ROOT / "sbom.cdx.json"
PROVENANCE = DIST_DIR / "provenance.json"

# Policy: only this builder is trusted to produce our packages.
TRUSTED_BUILDER = "https://github.com/habiba746/supply-chain-lab/local-lab-builder"

# Colours (same style as the other gates).
os.system("")  # lets Windows terminals show colours
RED, GREEN, YELLOW, BOLD, RESET = "\033[91m", "\033[92m", "\033[93m", "\033[1m", "\033[0m"


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            digest.update(chunk)
    return digest.hexdigest()


def check_signature(public_key, path):
    """Return None if the signature is valid, otherwise a problem description."""
    sig_path = DIST_DIR / (path.name + ".sig")
    if not path.exists():
        return "file is missing"
    if not sig_path.exists():
        return "no signature file found"
    try:
        signature = base64.b64decode(sig_path.read_text().strip())
        public_key.verify(signature, path.read_bytes())   # raises if wrong
    except (InvalidSignature, ValueError):
        return "signature is INVALID (file changed or signed by another key)"
    return None


def main():
    problems = []   # every BLOCK is added here
    print(f"\n{BOLD}=== Supply-chain gate: signature & provenance check ==={RESET}")

    if not PUBLIC_KEY_FILE.exists():
        print(f"{RED}RESULT: DEPLOY BLOCKED{RESET} - no public key. Run keygen.py first.")
        sys.exit(1)
    public_key = serialization.load_pem_public_key(PUBLIC_KEY_FILE.read_bytes())

    # --- Check 1: signatures on all three files ---
    print("\nSignatures:")
    signature_ok = {}
    for path in (PACKAGE, SBOM, PROVENANCE):
        problem = check_signature(public_key, path)
        signature_ok[path.name] = problem is None
        if problem is None:
            print(f"  {GREEN}[OK]{RESET} {path.name} signature is valid")
        else:
            print(f"  {RED}[BLOCK]{RESET} {path.name}: {problem}")
            problems.append(path.name)

    # --- Check 2 and 3: hashes and builder, read from the provenance ---
    print("\nProvenance:")
    if not signature_ok[PROVENANCE.name]:
        # An untrusted provenance cannot be used to judge anything else.
        print(f"  {YELLOW}[SKIP]{RESET} provenance is not trusted, so its hashes are not used")
    else:
        statement = json.loads(PROVENANCE.read_text())
        files_on_disk = {PACKAGE.name: PACKAGE, SBOM.name: SBOM}
        for subject in statement["subject"]:
            name = subject["name"]
            expected = subject["digest"]["sha256"]
            path = files_on_disk.get(name)
            actual = sha256_file(path) if path and path.exists() else "missing"
            if actual == expected:
                print(f"  {GREEN}[OK]{RESET} {name} hash matches provenance")
            else:
                print(f"  {RED}[BLOCK]{RESET} {name} hash MISMATCH")
                print(f"          expected {expected[:16]}...  found {actual[:16]}...")
                problems.append(name + " hash")

        builder = statement["predicate"]["runDetails"]["builder"]["id"]
        if builder == TRUSTED_BUILDER:
            print(f"  {GREEN}[OK]{RESET} built by the trusted builder")
        else:
            print(f"  {RED}[BLOCK]{RESET} unknown builder: {builder}")
            problems.append("builder")

    # --- Final decision ---
    print()
    if problems:
        print(f"{RED}{BOLD}RESULT: DEPLOY BLOCKED{RESET} ({len(problems)} blocking issues)\n")
        sys.exit(1)
    print(f"{GREEN}{BOLD}RESULT: PASS{RESET} - deploy allowed\n")
    sys.exit(0)


if __name__ == "__main__":
    main()