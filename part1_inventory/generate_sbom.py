"""
generate_sbom.py -- Part 1 (Inventory) of the supply-chain lab.

Builds a CycloneDX 1.5 SBOM (Software Bill of Materials) for every Python
package installed in the CURRENT environment, then prints an inventory table.

Plain English: it opens the "ingredient list" pip keeps for each installed
package and writes them all into one standard JSON file.

It covers the NTIA minimum elements from our slides:
    supplier, component name, version, unique identifier (purl),
    dependency relationships, SBOM author, timestamp.

Usage (run it with the project's virtual environment active):
    python part1_inventory/generate_sbom.py                    # writes sbom.cdx.json
    python part1_inventory/generate_sbom.py -o my_sbom.json    # custom output file
    python part1_inventory/generate_sbom.py --include-tools    # also list pip/setuptools/wheel
"""
import argparse
import json
import re
import uuid
from datetime import datetime, timezone
from importlib.metadata import distributions

# Packaging tools that exist in every virtual environment. They are not part
# of the app, so they are hidden by default to keep the inventory readable.
TOOLING = {"pip", "setuptools", "wheel"}


def normalize(name):
    """PEP 503 name normalization: 'Jinja2' and 'jinja_2' become comparable."""
    return re.sub(r"[-_.]+", "-", name).lower()


def supplier_of(meta):
    """Best available 'who made this' field from the package metadata."""
    for field in ("Author", "Maintainer", "Author-email", "Maintainer-email"):
        value = meta.get(field)
        if value and value.strip() and value.strip().upper() != "UNKNOWN":
            return value.strip()
    return "unknown"


def requirements_of(dist):
    """
    Names of the packages this package depends on (its Requires-Dist lines).
    Lines that only apply to optional 'extras' are skipped, because they are
    not installed by default.
    """
    names = []
    for req in dist.requires or []:
        if re.search(r"extra\s*==", req):
            continue
        match = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)", req)
        if match:
            names.append(normalize(match.group(1)))
    return names


def collect(include_tools):
    """Read every installed package in this environment."""
    packages = {}
    for dist in distributions():
        name = dist.metadata.get("Name")
        if not name:
            continue
        key = normalize(name)
        if key in TOOLING and not include_tools:
            continue
        packages[key] = {
            "name": name,
            "version": dist.version,
            "supplier": supplier_of(dist.metadata),
            "requires": requirements_of(dist),
        }
    return packages


def build_sbom(packages):
    """Turn the package list into a CycloneDX 1.5 JSON document."""
    components, dependencies = [], []
    for key, pkg in sorted(packages.items()):
        purl = f"pkg:pypi/{key}@{pkg['version']}"  # unique identifier
        components.append({
            "type": "library",
            "bom-ref": purl,
            "name": pkg["name"],
            "version": pkg["version"],
            "supplier": {"name": pkg["supplier"]},
            "purl": purl,
        })
        # Only link to dependencies that are actually installed.
        depends_on = [
            f"pkg:pypi/{dep}@{packages[dep]['version']}"
            for dep in pkg["requires"] if dep in packages
        ]
        dependencies.append({"ref": purl, "dependsOn": depends_on})

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "tools": {"components": [{"type": "application", "name": "generate_sbom.py"}]},
            "authors": [{"name": "Supply-chain lab team (Part 1: Inventory)"}],
            "component": {"type": "application", "name": "supply-chain-lab-app"},
        },
        "components": components,
        "dependencies": dependencies,
    }


def print_inventory(packages):
    """Human-readable table, including WHO pulled each package in."""
    required_by = {key: [] for key in packages}
    for key, pkg in packages.items():
        for dep in pkg["requires"]:
            if dep in required_by:
                required_by[dep].append(packages[key]["name"])

    print(f"\n{'PACKAGE':<20}{'VERSION':<11}{'PULLED IN BY':<32}SUPPLIER")
    print("-" * 90)
    for key, pkg in sorted(packages.items()):
        parents = ", ".join(sorted(required_by[key])) or "(installed directly)"
        print(f"{pkg['name']:<20}{pkg['version']:<11}{parents[:30]:<32}{pkg['supplier'][:28]}")
    print(f"\n{len(packages)} components found.")


def main():
    parser = argparse.ArgumentParser(description="Generate a CycloneDX SBOM for this environment.")
    parser.add_argument("-o", "--output", default="sbom.cdx.json", help="output file (default: sbom.cdx.json)")
    parser.add_argument("--include-tools", action="store_true", help="also list pip, setuptools and wheel")
    args = parser.parse_args()

    packages = collect(args.include_tools)
    sbom = build_sbom(packages)
    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(sbom, f, indent=2)

    print_inventory(packages)
    print(f"SBOM written to {args.output} (CycloneDX {sbom['specVersion']})")


if __name__ == "__main__":
    main()
