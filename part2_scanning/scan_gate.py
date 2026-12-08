#!/usr/bin/env python3
"""
Gate 2 - Vulnerability scan + policy   (Part 2 of supply-chain-lab)

What it does, in order:
  1. Reads sbom.cdx.json (CycloneDX, created by Part 1) and lists the packages.
  2. Asks OSV (api.osv.dev) which known vulnerabilities affect each version.
     Every answer is saved in data/osv_cache.json, so the demo also works
     offline (--offline) or when the network fails.
  3. Loads CISA's KEV list (vulnerabilities exploited in the wild), with the
     same online/offline fallback (data/kev.json).
  4. Applies a small VEX file (vex.json): "not_affected" / "fixed" statements
     suppress a finding, with the justification printed.
  5. Policy: BLOCK if a remaining finding is >= the threshold (default HIGH)
     or is listed in KEV, or if a package could not be checked at all
     (fail closed). Exit code 0 = PASS, 1 = BLOCKED.

Run from the repository root:
    python part2_scanning/scan_gate.py
    python part2_scanning/scan_gate.py --offline
    python part2_scanning/scan_gate.py --fail-on CRITICAL
Standard library only, Python 3.9+.
"""
import argparse
import json
import os
import re
import sys
import urllib.request
from datetime import date

HERE = os.path.dirname(os.path.abspath(__file__))
OSV_URL = "https://api.osv.dev/v1/query"
KEV_URL = ("https://www.cisa.gov/sites/default/files/feeds/"
           "known_exploited_vulnerabilities.json")

# Severity order, used to compare a finding against the --fail-on threshold.
RANK = {"UNKNOWN": 0, "LOW": 1, "MODERATE": 2, "HIGH": 3, "CRITICAL": 4}

# Terminal colours (same idea as Part 1: red = blocked, green = pass).
RED, GREEN, YELLOW, RESET = "\033[91m", "\033[92m", "\033[93m", "\033[0m"


# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------
def norm(name):
    """PEP 503 name normalisation: 'Pillow' and 'pillow' are the same package."""
    return re.sub(r"[-_.]+", "-", name).lower()


def vkey(version):
    """Turn '10.0.1' into (10, 0, 1) so versions can be compared."""
    return tuple(int(x) for x in re.findall(r"\d+", version))


def load_json(path, default):
    """Read a JSON file, or return `default` if it does not exist yet."""
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    return default


def save_json(path, data):
    """Write JSON, creating the folder if needed."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=1, sort_keys=True)


# --------------------------------------------------------------------------
# Step 1 - read the SBOM
# --------------------------------------------------------------------------
def read_sbom(path):
    """Return a sorted list of unique (name, version) for the Python packages."""
    with open(path, encoding="utf-8") as f:
        sbom = json.load(f)
    packages, skipped = set(), 0
    for comp in sbom.get("components", []):
        purl = comp.get("purl", "")
        name, version = comp.get("name"), comp.get("version")
        # Only PyPI packages can be checked against PyPI vulnerability data.
        if (purl and not purl.startswith("pkg:pypi/")) or not name or not version:
            skipped += 1
            continue
        packages.add((norm(name), version))
    return sorted(packages), skipped


# --------------------------------------------------------------------------
# Step 2 - vulnerability data from OSV (with offline cache)
# --------------------------------------------------------------------------
def query_osv(name, version):
    """Ask api.osv.dev about one package version. Follows result pages."""
    body = {"package": {"name": name, "ecosystem": "PyPI"}, "version": version}
    vulns = []
    while True:
        req = urllib.request.Request(
            OSV_URL, data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.load(resp)
        vulns += data.get("vulns", [])
        token = data.get("next_page_token")
        if not token:
            return vulns
        body["page_token"] = token


def slim(vulns, name):
    """Keep only the fields we need, so the cache file stays small and readable."""
    out = []
    for v in vulns:
        # Collect the versions in which this vulnerability was fixed.
        fixed = []
        for aff in v.get("affected", []):
            if norm(aff.get("package", {}).get("name", "")) != name:
                continue
            for rng in aff.get("ranges", []):
                fixed += [e["fixed"] for e in rng.get("events", []) if "fixed" in e]
        # GitHub advisories carry a text severity (LOW/MODERATE/HIGH/CRITICAL).
        sev = str(v.get("database_specific", {}).get("severity", "UNKNOWN")).upper()
        sev = "MODERATE" if sev == "MEDIUM" else sev
        out.append({
            "id": v.get("id", ""),
            "aliases": v.get("aliases", []),
            "summary": v.get("summary", ""),
            "severity": sev if sev in RANK else "UNKNOWN",
            "fixed": sorted(set(fixed), key=vkey),
        })
    return out


def get_vulns(name, version, cache, offline):
    """Online first (and refresh the cache); otherwise fall back to the cache."""
    key = "%s==%s" % (name, version)
    if not offline:
        try:
            cache[key] = slim(query_osv(name, version), name)
            return cache[key], "online"
        except (OSError, ValueError):
            pass  # network or parsing problem -> use the cached copy
    if key in cache:
        return cache[key], "cache"
    return None, "none"


def group_by_cve(vulns):
    """OSV lists the same flaw under several IDs (GHSA-..., PYSEC-..., CVE-...).
    Merge them into one finding per CVE and keep the highest severity."""
    groups = {}
    for v in vulns:
        ids = [v["id"]] + v["aliases"]
        cve = next((i for i in ids if i.startswith("CVE-")), v["id"])
        g = groups.setdefault(cve, {"cve": cve, "ids": set(), "severity": "UNKNOWN",
                                    "summary": "", "fixed": set()})
        g["ids"].update(ids)
        if RANK[v["severity"]] > RANK[g["severity"]]:
            g["severity"] = v["severity"]
        g["summary"] = g["summary"] or v["summary"]
        g["fixed"].update(v["fixed"])
    return list(groups.values())


# --------------------------------------------------------------------------
# Step 3 - CISA KEV list (known exploited vulnerabilities)
# --------------------------------------------------------------------------
def load_kev(path, offline):
    """Return (set_of_CVE_ids, source). Online refreshes the local copy."""
    if not offline:
        try:
            with urllib.request.urlopen(KEV_URL, timeout=15) as resp:
                data = json.load(resp)
            cves = sorted(item["cveID"] for item in data["vulnerabilities"])
            save_json(path, {"source": KEV_URL, "saved": str(date.today()), "cves": cves})
            return set(cves), "online"
        except (OSError, ValueError, KeyError):
            pass
    saved = load_json(path, None)
    if saved:
        return set(saved["cves"]), "cache"
    return set(), "none"


# --------------------------------------------------------------------------
# Step 4 - VEX statements
# --------------------------------------------------------------------------
def find_vex(finding, component, statements):
    """Return the VEX statement that matches this finding and component, if any."""
    for s in statements:
        if s.get("vulnerability") in finding["ids"] and \
                norm(s.get("component", "*")) in ("*", component):
            return s
    return None


# --------------------------------------------------------------------------
# Main: scan + policy
# --------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description="Gate 2: vulnerability scan + policy")
    ap.add_argument("--sbom", default="sbom.cdx.json", help="CycloneDX SBOM from Part 1")
    ap.add_argument("--vex", default=os.path.join(HERE, "vex.json"), help="VEX statements")
    ap.add_argument("--fail-on", default="HIGH", type=str.upper,
                    choices=["LOW", "MODERATE", "HIGH", "CRITICAL"],
                    help="minimum severity that blocks (default HIGH)")
    ap.add_argument("--offline", action="store_true", help="use only the local data/ copies")
    ap.add_argument("--data-dir", default=os.path.join(HERE, "data"))
    args = ap.parse_args()

    osv_path = os.path.join(args.data_dir, "osv_cache.json")
    kev_path = os.path.join(args.data_dir, "kev.json")

    # Read the SBOM. If it is missing we cannot verify anything, so we block.
    try:
        packages, skipped = read_sbom(args.sbom)
    except (OSError, ValueError) as err:
        print("%s[BLOCK] cannot read %s (%s). Run part1_inventory/generate_sbom.py first.%s"
              % (RED, args.sbom, err, RESET))
        return 1

    cache = load_json(osv_path, {})
    kev, kev_src = load_kev(kev_path, args.offline)
    vex = load_json(args.vex, {}).get("statements", [])

    print("Gate 2 - Vulnerability scan  (block on >= %s or KEV)" % args.fail_on)
    print("SBOM: %s | %d Python packages (%d non-Python skipped) | KEV: %d CVEs (%s)\n"
          % (args.sbom, len(packages), skipped, len(kev), kev_src))

    blockers, suppressed, warnings, other = [], [], [], 0
    threshold = RANK[args.fail_on]

    for name, version in packages:
        vulns, source = get_vulns(name, version, cache, args.offline)
        if vulns is None:
            warnings.append("%s %s: no vulnerability data (run once online to fill the cache)"
                            % (name, version))
            continue
        pkg_findings = group_by_cve(vulns)
        pkg_blockers = 0
        for f in pkg_findings:
            in_kev = f["cve"] in kev or any(i in kev for i in f["ids"])
            if RANK[f["severity"]] < threshold and not in_kev:
                other += 1  # real finding, but below the policy threshold
                continue
            statement = find_vex(f, name, vex)
            if statement and statement.get("status") in ("not_affected", "fixed"):
                suppressed.append((name, version, f["cve"], statement))
                continue
            # Smallest version above the installed one that fixes this CVE.
            later = [x for x in f["fixed"] if vkey(x) > vkey(version)]
            blockers.append({"name": name, "version": version, "cve": f["cve"],
                             "severity": f["severity"], "kev": in_kev,
                             "summary": f["summary"],
                             "need": min(later, key=vkey) if later else None})
            pkg_blockers += 1
        state = "%sBLOCK (%d)%s" % (RED, pkg_blockers, RESET) if pkg_blockers \
            else "%sok%s" % (GREEN, RESET)
        print("  %-20s %-10s %3d known, data: %-6s -> %s"
              % (name, version, len(pkg_findings), source, state))

    # Show every blocking finding, worst first (KEV, then severity).
    if blockers:
        print("\nBlocking findings:")
        blockers.sort(key=lambda b: (not b["kev"], -RANK[b["severity"]], b["name"]))
        for b in blockers[:15]:
            print("  %s[BLOCK]%s %s %s  %s  %s%s"
                  % (RED, RESET, b["name"], b["version"], b["cve"], b["severity"],
                     "  KEV (exploited in the wild)" if b["kev"] else ""))
        if len(blockers) > 15:
            print("  ... and %d more" % (len(blockers) - 15))

    for name, version, cve, s in suppressed:
        print("  %s[VEX]%s   %s %s  %s  %s: %s"
              % (YELLOW, RESET, name, version, cve, s["status"], s.get("justification", "")))
    for w in warnings:
        print("  %s[WARN]%s  %s" % (YELLOW, RESET, w))
    if other:
        print("\n%d lower-severity findings are below the threshold (not blocking)." % other)

    # Final decision + a concrete fix hint per package.
    if blockers:
        print("\nHow to fix:")
        for name in sorted({b["name"] for b in blockers}):
            mine = [b for b in blockers if b["name"] == name]
            needs = [b["need"] for b in mine if b["need"]]
            hint = "upgrade to >= %s" % max(needs, key=vkey) if needs else "no fixed version listed"
            print("  %s: %s (then regenerate the SBOM and rescan)" % (name, hint))
        print("\n%sDEPLOY BLOCKED%s: %d blocking finding(s)." % (RED, RESET, len(blockers)))
        result = 1
    elif warnings:
        # Fail closed: a package we could not check must not be waved through.
        print("\n%sDEPLOY BLOCKED%s: %d package(s) could not be checked (no OSV data online or in cache)."
              % (RED, RESET, len(warnings)))
        result = 1
    else:
        print("\n%sPASS%s: no blocking findings in %d packages." % (GREEN, RESET, len(packages)))
        result = 0

    if not args.offline:
        save_json(osv_path, cache)  # keep the offline copy fresh
    return result


if __name__ == "__main__":
    sys.exit(main())
