# Supply-Chain Lab: SBOM and SLSA in Practice

**Web Security (CCY4104) · 12th Project · AAST**
Team: Adham Sharaky · Habiba Ibrahim · Omar Darwish

A small Flask app is protected by three security gates. Each gate stops a
different software supply-chain attack before the app is deployed.

```
pip install ──► Gate 1: Inventory ──► Gate 2: Vulnerability scan ──► Gate 3: Sign & verify ──► Deploy
                (typosquatting)       (vulnerable dependency)        (tampered artifact)
```

| Part | Folder | Attack it stops | Owner |
|---|---|---|---|
| 1 · Inventory (SBOM) | `part1_inventory/` | Typosquatted package | Habiba Ibrahim |
| 2 · Vulnerability scan | `part2_scanning/` | Known-vulnerable dependency | _TBD_ |
| 3 · Sign & verify | `part3_signing/` | Artifact tampered after build | _TBD_ |

> **Lab safety:** everything runs locally on `127.0.0.1`. The fake package in
> `fake_packages/` is harmless: it only writes a text file listing the *names*
> of secret-looking environment variables (never their values) and sends
> nothing anywhere. No real or third-party system is touched.

---

## Repository layout

```
supply-chain-lab/
├── app/                        Shared Flask app (the target)
│   ├── app.py
│   ├── requirements.txt          Start: typo + vulnerable Pillow 10.0.0
│   ├── requirements-fixed.txt    After Gate 1: typo removed
│   └── requirements-patched.txt  After Gate 2: Pillow upgraded to 13.0.0
├── fake_packages/
│   └── reqeusts/setup.py       Fake typosquat of "requests" (lab only)
├── part1_inventory/            Part 1: SBOM generation + inventory gate
│   ├── generate_sbom.py
│   ├── inventory_gate.py
│   └── approved_components.json
├── part2_scanning/             Part 2 (coming)
└── part3_signing/              Part 3 (coming)
```

## Requirements

- Python **3.12** for everyone (install it from https://www.python.org/downloads/). Other versions cannot install the exact package versions the demo needs.
- Internet access for the first `pip install` only

## Setup (run from the repository root)

**macOS / Linux**
```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
```

**Windows (PowerShell)**
```powershell
py -3.12 -m venv .venv
.venv\Scripts\activate
python -m pip install --upgrade pip
```

> `pip install --upgrade pip` is required: older pip versions build local
> packages in a temporary folder, and the demo output would not appear.

## Run the whole pipeline

```bash
python pipeline.py build    # Gate 1 -> Gate 2 -> sign the release
python pipeline.py deploy   # Gate 3 (verify) -> start the app
```
The pipeline stops at the first gate that fails. The full demo story:

| Step | Who | Command | Result |
|---|---|---|---|
| 1 | Habiba | `pip install -r app/requirements.txt`, then `python pipeline.py build` | Stopped at **Gate 1** (typosquat `reqeusts`) |
| 2 | Habiba | `pip uninstall -y reqeusts`, then `python pipeline.py build` | Gate 1 passes, stopped at **Gate 2** (Pillow 10.0.0) |
| 3 | Adham | `pip install -r app/requirements-patched.txt`, then `python pipeline.py build` | Gates 1-2 pass, release signed |
| 4 | Omar | `python pipeline.py deploy` | Gate 3 passes, app starts |
| 5 | Omar | tamper with `dist/`, then `python pipeline.py deploy` | Stopped at **Gate 3** |

---

## Part 1 · Inventory (SBOM): Habiba Ibrahim

**Idea:** you cannot protect what you cannot see. We generate a CycloneDX SBOM
of everything installed, compare it with a team-approved list, and block the
deploy if anything unexpected is present. Names that closely resemble popular
packages are reported as likely typosquats.

### 1. Before: the attack succeeds silently

macOS / Linux:
```bash
MY_API_KEY=demo123 pip install -r app/requirements.txt
cat lab_output/STOLEN.txt
```
Windows:
```powershell
$env:MY_API_KEY="demo123"; pip install -r app/requirements.txt
type lab_output\STOLEN.txt
```
The fake package `reqeusts` ran code during installation and found `MY_API_KEY`.
The app still works normally, so nobody notices.

### 2. Generate the SBOM

```bash
python part1_inventory/generate_sbom.py
```
Writes `sbom.cdx.json` (CycloneDX 1.5) and prints an inventory table.
`reqeusts` shows an **unknown** supplier and is the only reason `requests` is installed.

### 3. After: the gate blocks the deploy

```bash
python part1_inventory/inventory_gate.py
python part1_inventory/inventory_gate.py && python app/app.py
```
Result: `[BLOCK] reqeusts 1.0.0 is NOT approved and looks like 'requests' (88% similar)`
and **DEPLOY BLOCKED**. The app does not start (`&&` only runs it if the gate passes).

### 4. Fix it: the gate passes

```bash
pip uninstall -y reqeusts
python part1_inventory/generate_sbom.py
python part1_inventory/inventory_gate.py && python app/app.py
```
Result: **PASS**, and the app starts on http://127.0.0.1:5000 (stop it with `Ctrl + C`).

### 5. Stronger: check before installing

```bash
python part1_inventory/inventory_gate.py --requirements app/requirements.txt        # BLOCKED
python part1_inventory/inventory_gate.py --requirements app/requirements-fixed.txt  # PASS
```
This catches the typo before pip runs, so the malicious install code never executes.
The SBOM check is still needed because it also sees indirect (transitive)
dependencies that the requirements file does not list.

### Gate rules

| Rule | Result |
|---|---|
| Component not on the approved list | BLOCK |
| …and its name is ≥ 80% similar to a popular package | BLOCK, reported as likely typosquat |
| Version is not one of the approved versions | BLOCK |
| No supplier information | WARN |

Exit code `0` = pass, `1` = blocked, so the gate can be used in scripts and CI pipelines.

---

## Part 2 · Vulnerability scan

_To be added. Reads `sbom.cdx.json` from Part 1._

## Part 3 · Sign & verify

_To be added._

---

## References

- CycloneDX specification (ECMA-424): https://cyclonedx.org/specification/overview/
- NTIA, *The Minimum Elements for a Software Bill of Materials* (2021)
- Package URL (purl) specification: https://github.com/package-url/purl-spec
- PEP 503, name normalization: https://peps.python.org/pep-0503/
- Python `importlib.metadata`: https://docs.python.org/3/library/importlib.metadata.html
- Python `difflib.SequenceMatcher`: https://docs.python.org/3/library/difflib.html
- SLSA specification v1.0: https://slsa.dev/spec/v1.0/
