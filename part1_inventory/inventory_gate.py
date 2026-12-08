"""
inventory_gate.py -- Part 1 (Inventory) of the supply-chain lab: the DEFENSE.

Plain English: before the app is deployed, this script compares "what we are
about to ship" with "what the team approved". Anything unexpected stops the
deploy. If an unexpected name looks almost like a famous package, it is
reported as a likely typosquat.

Two modes:
  1. SBOM mode (after install, the main demo):
         python part1_inventory/inventory_gate.py --sbom sbom.cdx.json
     Checks every installed component, including indirect (transitive) ones.

  2. Requirements mode (before install, the stronger version):
         python part1_inventory/inventory_gate.py --requirements app/requirements.txt
     Checks the dependency file BEFORE pip runs, so a malicious setup.py
     never gets the chance to execute.

Exit code 0 = PASS (deploy allowed), 1 = BLOCKED. Scripts and CI pipelines use
the exit code, e.g.:   python part1_inventory/inventory_gate.py && python app/app.py
"""
import argparse
import json
import re
import sys
from difflib import SequenceMatcher
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_APPROVED = HERE / "approved_components.json"

# Very popular PyPI names that attackers like to imitate. A look-alike of any
# of these is suspicious even if the real package is not in our project.
POPULAR = {
    "requests", "flask", "django", "numpy", "pandas", "urllib3", "pillow",
    "jinja2", "werkzeug", "cryptography", "boto3", "setuptools", "pyyaml",
    "click", "certifi", "idna", "six", "python-dateutil", "colorama", "matplotlib",
}
SIMILARITY_THRESHOLD = 0.80  # 80% similar names count as "look-alike"

# Packaging tools are present in every virtual environment; they are not app code.
TOOLING = {"pip", "setuptools", "wheel"}

# Terminal colours (ignored if the terminal does not support them).
RED, YELLOW, GREEN, BOLD, RESET = "\033[91m", "\033[93m", "\033[92m", "\033[1m", "\033[0m"


def normalize(name):
    """PEP 503 normalization so 'Jinja2', 'jinja2' and 'jinja_2' compare equal."""
    return re.sub(r"[-_.]+", "-", name).lower()


def closest_lookalike(name, known_names):
    """Return (real_name, similarity) if `name` looks like a known package, else None."""
    best, best_score = None, 0.0
    for known in known_names:
        if known == name:
            continue
        score = SequenceMatcher(None, name, known).ratio()
        if score > best_score:
            best, best_score = known, score
    if best_score >= SIMILARITY_THRESHOLD:
        return best, best_score
    return None


# ---------------------------------------------------------------- loading input
def load_approved(path):
    """Return {package name: [approved versions]}. A JSON value may be one
    version ("2.2.5") or a list of reviewed versions (["10.0.0", "13.0.0"])."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return {normalize(name): (versions if isinstance(versions, list) else [versions])
            for name, versions in data["approved"].items()}


def components_from_sbom(path):
    """Read (name, version, supplier) for every component in a CycloneDX SBOM."""
    sbom = json.loads(Path(path).read_text(encoding="utf-8"))
    if sbom.get("bomFormat") != "CycloneDX":
        sys.exit(f"{path} is not a CycloneDX SBOM.")
    items = []
    for comp in sbom.get("components", []):
        supplier = (comp.get("supplier") or {}).get("name", "unknown")
        items.append((normalize(comp["name"]), comp.get("version"), supplier))
    return items


def components_from_requirements(path):
    """
    Read (name, version, supplier) from a requirements.txt file.
    'name==1.2.3' gives a pinned version; a local folder like
    './fake_packages/reqeusts' is treated as the package named after the folder.
    """
    items = []
    for raw in Path(path).read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        if line.startswith((".", "/")):  # local path install
            items.append((normalize(Path(line).name), None, "local folder"))
            continue
        match = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:==\s*([^\s;]+))?", line)
        if match:
            items.append((normalize(match.group(1)), match.group(2), "not checked yet"))
    return items


# ---------------------------------------------------------------------- checks
def check(components, approved):
    """Apply the gate rules. Returns a list of (level, message)."""
    findings = []
    known_names = set(approved) | POPULAR

    for name, version, supplier in components:
        if name in TOOLING:
            continue

        label = f"{name} {version}" if version else name

        # Rule 1: every component must be on the approved list.
        if name not in approved:
            lookalike = closest_lookalike(name, known_names)
            if lookalike:
                real, score = lookalike
                findings.append(("BLOCK", f"{label} is NOT approved and looks like "
                                          f"'{real}' ({score:.0%} similar) -> likely TYPOSQUAT"))
            else:
                findings.append(("BLOCK", f"{label} is NOT on the approved list"))
            if supplier == "unknown":
                findings.append(("WARN", f"{name} has no supplier information"))
            continue

        # Rule 2: the version must be the reviewed one (stops surprise updates).
        if version and version not in approved[name]:
            allowed = " or ".join(approved[name])
            findings.append(("BLOCK", f"{name} is version {version}, but {allowed} was approved"))

        # Rule 3: approved components should still say who made them.
        if supplier == "unknown":
            findings.append(("WARN", f"{name} has no supplier information"))

    return findings


def report(findings, source, count):
    print(f"\n{BOLD}=== Supply-chain gate: inventory check ==={RESET}")
    print(f"Checked {count} components from {source}\n")
    colour = {"BLOCK": RED, "WARN": YELLOW}
    for level, message in findings:
        print(f"  {colour[level]}[{level}]{RESET} {message}")
    if not findings:
        print(f"  {GREEN}[OK]{RESET} every component is approved")

    blocks = sum(1 for level, _ in findings if level == "BLOCK")
    if blocks:
        print(f"\n{RED}{BOLD}RESULT: DEPLOY BLOCKED{RESET} ({blocks} blocking issue{'s' if blocks > 1 else ''})\n")
        return 1
    print(f"\n{GREEN}{BOLD}RESULT: PASS{RESET} - deploy allowed\n")
    return 0


def main():
    parser = argparse.ArgumentParser(description="Block deploys that contain unapproved components.")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--sbom", help="CycloneDX SBOM to check (default: sbom.cdx.json)")
    source.add_argument("--requirements", help="requirements.txt to check BEFORE installing")
    parser.add_argument("--approved", default=DEFAULT_APPROVED, help="approved list (JSON)")
    args = parser.parse_args()

    approved = load_approved(args.approved)
    if args.requirements:
        components, label = components_from_requirements(args.requirements), args.requirements
    else:
        path = args.sbom or "sbom.cdx.json"
        components, label = components_from_sbom(path), path

    sys.exit(report(check(components, approved), label, len(components)))


if __name__ == "__main__":
    main()
