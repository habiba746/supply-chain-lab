"""
keygen.py -- Part 3 (Sign & verify), Step 1: create the Ed25519 key pair.

Plain English: a key pair is two linked files.
  * PRIVATE key  -> only the trusted builder has it. It is used to SIGN.
  * PUBLIC key   -> given to everyone who needs to CHECK a signature.
Anyone can verify with the public key, but nobody can forge a signature
without the private key. That is why the private key must never be committed.

Usage (run from the repository root, with the part3 'venv' active):
    python part3_signing/keygen.py
"""
import hashlib
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

# All keys live in part3_signing/keys/ (this folder is git-ignored).
KEYS_DIR = Path(__file__).parent / "keys"
PRIVATE_KEY_FILE = KEYS_DIR / "signing.key"
PUBLIC_KEY_FILE = KEYS_DIR / "signing.pub"


def main():
    KEYS_DIR.mkdir(exist_ok=True)

    # 1. Generate a fresh random private key (Ed25519 = modern, fast, small).
    private_key = Ed25519PrivateKey.generate()

    # 2. The public key is derived from the private key.
    public_key = private_key.public_key()

    # 3. Save the private key as PEM text (no password, to keep the lab simple).
    PRIVATE_KEY_FILE.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )

    # 4. Save the public key as PEM text.
    public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    PUBLIC_KEY_FILE.write_bytes(public_bytes)

    # 5. A short fingerprint lets people confirm they hold the same public key.
    fingerprint = hashlib.sha256(public_bytes).hexdigest()[:16]

    print("[keygen] Ed25519 key pair created")
    print(f"[keygen] private key : {PRIVATE_KEY_FILE.relative_to(Path.cwd())}  (SECRET - never commit)")
    print(f"[keygen] public key  : {PUBLIC_KEY_FILE.relative_to(Path.cwd())}  (safe to share)")
    print(f"[keygen] public key fingerprint: {fingerprint}")


if __name__ == "__main__":
    main()