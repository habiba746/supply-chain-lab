"""
attest.py -- Part 3 (Sign & verify), Step 3: provenance + signatures.

Plain English: after the build, the trusted builder does two things.
  1. Writes a PROVENANCE file: a signed "birth certificate" that says which
     files were built, from which source commit, by which builder, and the
     SHA-256 fingerprint of each file. The layout follows the in-toto
     Statement format with a SLSA provenance v1 predicate.
  2. SIGNS the package, the SBOM and the provenance with the Ed25519
     private key. Each signature is saved in dist/ as <name>.sig.

Later, the verifier (Gate 3) uses only the PUBLIC key to check all of this.

Usage (run from the repository root, with the part3 'venv' active):
    python part3_signing/attest.py
"""
import base64
import hashlib
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent
DIST_DIR = HERE / "dist"

PACKAGE = DIST_DIR / "myapp-1.0.0.tar.gz"   # made by build_package.py
SBOM = REPO_ROOT / "sbom.cdx.json"          # made by Part 1
PROVENANCE = DIST_DIR / "provenance.json"   # made by this script
PRIVATE_KEY_FILE = HERE / "keys" / "signing.key"

REPO_URL = "https://github.com/habiba746/supply-chain-lab"
BUILDER_ID = REPO_URL + "/local-lab-builder"


def sha256_file(path):
    """SHA-256 fingerprint of a file."""
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            digest.update(chunk)
    return digest.hexdigest()


def git_commit():
    """The commit the package was built from ('unknown' if git is missing)."""
    try:
        result = subprocess.run(["git", "rev-parse", "HEAD"], cwd=REPO_ROOT,
                                capture_output=True, text=True, check=True)
        return result.stdout.strip()
    except Exception:
        return "unknown"


def sign_file(private_key, path):
    """Sign the exact bytes of a file; save the signature in dist/ as <file>.sig."""
    signature = private_key.sign(path.read_bytes())
    sig_path = DIST_DIR / (path.name + ".sig")
    sig_path.write_text(base64.b64encode(signature).decode() + "\n")
    return sig_path


def build_provenance():
    """in-toto Statement v1 + SLSA provenance v1 predicate."""
    commit = git_commit()
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "_type": "https://in-toto.io/Statement/v1",
        # subject = the files this statement is about, with their hashes
        "subject": [
            {"name": PACKAGE.name, "digest": {"sha256": sha256_file(PACKAGE)}},
            {"name": SBOM.name, "digest": {"sha256": sha256_file(SBOM)}},
        ],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": REPO_URL + "/build_package@v1",
                "externalParameters": {
                    "source": REPO_URL,
                    "commit": commit,
                    "entryPoint": "part3_signing/build_package.py",
                },
                "resolvedDependencies": [
                    {"uri": "git+" + REPO_URL, "digest": {"gitCommit": commit}}
                ],
            },
            "runDetails": {
                "builder": {"id": BUILDER_ID},
                "metadata": {"finishedOn": now},
            },
        },
    }


def main():
    # Make sure the inputs exist before doing anything.
    for needed, hint in [(PACKAGE, "python part3_signing/build_package.py"),
                         (SBOM, "python part1_inventory/generate_sbom.py"),
                         (PRIVATE_KEY_FILE, "python part3_signing/keygen.py")]:
        if not needed.exists():
            print(f"[attest] missing {needed.name}. Run: {hint}")
            sys.exit(1)

    private_key = serialization.load_pem_private_key(
        PRIVATE_KEY_FILE.read_bytes(), password=None)

    # 1. Write the provenance file (sorted keys = same bytes every time).
    PROVENANCE.write_text(json.dumps(build_provenance(), indent=2, sort_keys=True) + "\n")
    print("[attest] provenance written :", PROVENANCE.relative_to(REPO_ROOT))

    # 2. Sign the package, the SBOM and the provenance.
    for path in (PACKAGE, SBOM, PROVENANCE):
        sig = sign_file(private_key, path)
        print(f"[attest] signed {path.name:<20} -> {sig.name}")

    print("[attest] done. The artifact is built, described and signed.")


if __name__ == "__main__":
    main()