## Part 2 · Vulnerability scan: Adham Sharaky

**Idea:** a package can be on the approved list and still be dangerous if its version has a known flaw. Gate 2 reads the SBOM from Part 1, looks up each version in the OSV database, and blocks the deploy on High/Critical findings or anything CISA lists as exploited in the wild (KEV). A small VEX file lets us record "this flaw does not affect us" with a reason.

### 1. Before: the vulnerable version deploys silently

```
pip install pillow==8.1.0
python part1_inventory/generate_sbom.py
python app/app.py          # starts normally, nobody notices the flaw
```

Pillow 8.1.0 bundles a libwebp version affected by CVE-2023-4863 (heap overflow, in KEV).

### 2. After: the gate blocks the deploy

```
python part2_scanning/scan_gate.py
python part2_scanning/scan_gate.py && python app/app.py
```

Result: `[BLOCK] pillow 8.1.0  CVE-2023-4863  HIGH  KEV` and **DEPLOY BLOCKED**. The app does not start.

### 3. Fix it: the gate passes

```
pip install --upgrade pillow
python part1_inventory/generate_sbom.py
python part2_scanning/scan_gate.py && python app/app.py
```

Result: **PASS**. (If another package is still flagged, the "How to fix" lines name the version to upgrade to.)

### 4. Offline mode and VEX

```
python part2_scanning/scan_gate.py --offline          # uses data/osv_cache.json and data/kev.json
python part2_scanning/scan_gate.py --fail-on CRITICAL # change the policy threshold
```

To suppress a finding, add a statement to `part2_scanning/vex.json`:

```
{"statements": [{"vulnerability": "CVE-2023-4863", "component": "pillow",
                 "status": "not_affected", "justification": "we never decode WebP images"}]}
```

`not_affected` and `fixed` suppress the finding (the justification is printed). `affected` and `under_investigation` still block.

### Gate rules

| Rule                                                    | Result                    |
| ------------------------------------------------------- | ------------------------- |
| Finding at or above `--fail-on` (default HIGH)          | BLOCK                     |
| Finding listed in CISA KEV, any severity                | BLOCK                     |
| Finding covered by a `not_affected` / `fixed` VEX entry | Suppressed, reason shown  |
| Package with no OSV data online or in the cache         | BLOCK (fail closed)       |

Exit code `0` = pass, `1` = blocked. Standard library only (no extra `pip install`).

References: OSV API https://google.github.io/osv.dev/api/ · CISA KEV https://www.cisa.gov/known-exploited-vulnerabilities-catalog · CycloneDX VEX https://cyclonedx.org/capabilities/vex/
