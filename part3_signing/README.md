# Part 3 · Sign & verify: Omar Darwish

**Idea:** a package can be tampered with *after* it is built (a hacked build
server, a poisoned mirror, a man in the middle). At build time we **sign** the
package, the SBOM and a SLSA-style **provenance** file. Before deploying, Gate 3
checks every signature with the public key and compares every SHA-256 with the
provenance. A modified file is rejected.

## Setup (once)

The signing tools need the `cryptography` library. They get their **own
environment**, so the library does not appear in the app's SBOM (Gate 1 would
block packages that are not on the approved list). Use Python 3.12, the same as
the rest of the team. Run from the repo root.

**Windows**
```
py -3.12 -m venv part3_signing\venv
part3_signing\venv\Scripts\activate
pip install -r part3_signing/requirements.txt
```
**macOS / Linux**
```bash
python3.12 -m venv part3_signing/venv
source part3_signing/venv/bin/activate
pip install -r part3_signing/requirements.txt
```
`sign.py` and `verify.py` find `part3_signing/venv` by themselves, so the team
`.venv` does not need `cryptography`.

## Run with the team pipeline

```bash
python pipeline.py build      # Gate 1 -> Gate 2 -> sign.py signs the release
python pipeline.py deploy     # verify.py (Gate 3) -> the app starts
```
Then the attack:
```bash
python part3_signing/attack_tamper.py   # the attacker modifies the built package
python pipeline.py deploy               # stopped at Gate 3
```
Result: `[BLOCK]` signature INVALID, `[BLOCK]` hash MISMATCH, **DEPLOY BLOCKED**,
and the app does not start. To restore a good release, run `python pipeline.py build` again.

## Stand-alone demo (without the pipeline)

### 1. Create the keys and the signed package

```bash
python part3_signing/sign.py            # keys (first time), package, provenance, signatures
python part3_signing/deploy.py          # Gate 3 passes, the app starts for 3 seconds
```

### 2. Before: the attack succeeds silently

```bash
python part3_signing/attack_tamper.py        # attacker modifies the built package
python part3_signing/deploy.py --unsafe      # deploys with NO check
```
The malicious line runs inside the deployed app and creates
`ATTACKER_WAS_HERE.txt`. The app still starts, so nobody notices.

### 3. After: the gate blocks the deploy

```bash
python part3_signing/deploy.py
```
Result: `[BLOCK]` signature INVALID, `[BLOCK]` hash MISMATCH, then
**DEPLOY BLOCKED**. Nothing is deployed.

### 4. Fix it: the original passes

```bash
python part3_signing/sign.py
python part3_signing/deploy.py
```
Result: **PASS**, and the app starts. The package hash is the same as the first
build, because the build is reproducible.

## Files

| File | What it does |
|---|---|
| `sign.py` | Pipeline stage: runs keygen (first time), build_package and attest |
| `verify.py` | Pipeline stage: runs Gate 3 (`verify_gate.py`) |
| `signing_env.py` | Helper: runs the scripts with `part3_signing/venv` |
| `keygen.py` | Creates the Ed25519 key pair in `keys/` (git-ignored) |
| `build_package.py` | Builds a reproducible `.tar.gz` and prints its SHA-256 |
| `attest.py` | Writes the in-toto / SLSA provenance and signs package, SBOM and provenance |
| `verify_gate.py` | **Gate 3**: checks signatures, hashes and the trusted builder |
| `attack_tamper.py` | Simulates the attacker (lab only, harmless payload) |
| `deploy.py` | Unpacks and starts the app; `--unsafe` skips the gate |

## Gate rules

| Check | Result if it fails |
|---|---|
| Signature of package, SBOM or provenance is not valid | BLOCK |
| SHA-256 on disk differs from the provenance | BLOCK |
| Provenance names an unknown builder | BLOCK |
| Provenance signature invalid | BLOCK, and its hashes are not trusted |

Exit code `0` = pass, `1` = blocked, so it chains with `&&`.
The private key (`keys/signing.key`) is never committed.

## References

- in-toto Attestation Framework, Statement v1: https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md
- SLSA provenance v1: https://slsa.dev/spec/v1.0/provenance
- Python `cryptography`, Ed25519 signing: https://cryptography.io/en/latest/hazmat/primitives/asymmetric/ed25519/
- RFC 8032, Edwards-Curve Digital Signature Algorithm (Ed25519): https://datatracker.ietf.org/doc/html/rfc8032