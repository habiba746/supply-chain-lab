# Team Checklist: Supply-Chain Lab (CCY4104, 12th Project)

Follow these in order and tick each box as you go. Part 1 (Inventory) is
already done and in the repo; use it as the example for your own part.

| Part | Owner | Folder |
|---|---|---|
| 1 · Inventory (SBOM) | Habiba | `part1_inventory/` ✅ |
| 2 · Vulnerability scan | ______ | `part2_scanning/` |
| 3 · Sign & verify | ______ | `part3_signing/` |

**Deadline for code in the repo:** ______  **Discussion day:** ______

---

## 1. Get set up (once, about 15 minutes)

- [ ] Create a free GitHub account at https://github.com (use the email Habiba invites)
- [ ] Accept the invitation email ("You've been invited to collaborate…")
- [ ] Install **VS Code**: https://code.visualstudio.com
- [ ] Install **Git**
  - Mac: open Terminal, type `git --version`, and click *Install* if a popup appears
  - Windows: https://git-scm.com/download/win (keep all default options)
- [ ] Install **Python 3.12** from https://www.python.org/downloads/ (Windows: tick **"Add Python to PATH"**).
  Check: `python3.12 --version` (Mac) or `py -3.12 --version` (Windows). The whole team uses 3.12.

## 2. Get the code (about 5 minutes)

- [ ] Open VS Code → **Source Control** icon on the left → **Clone Repository**
- [ ] Paste the repo link: `https://github.com/________/supply-chain-lab`
- [ ] Choose a folder to save it in, then click **Open** when VS Code asks
- [ ] Open the VS Code terminal: menu **Terminal → New Terminal**

## 3. Run Part 1 yourself (about 15 minutes)

The TA can ask **any** of us about **any** part, so everyone must run everything.

- [ ] Follow the **Setup** and **Part 1** sections of `README.md`, step by step
- [ ] You saw `STOLEN.txt` listing `MY_API_KEY`
- [ ] The gate showed red **DEPLOY BLOCKED** for `reqeusts`
- [ ] After `pip uninstall -y reqeusts`, the gate showed green **PASS** and the app started
- [ ] You can explain in one sentence what a typosquat is and how the gate catches it

## 4. Build your part: rules that keep the three parts compatible

- [ ] All your code goes in **your folder only** (`part2_scanning/` or `part3_signing/`)
- [ ] **Python only** (3.12), with comments explaining each block (TA requirement)
- [ ] Run everything **from the repo root**, e.g. `python part2_scanning/scan_gate.py`
- [ ] Read and write the SBOM as **`sbom.cdx.json`** in the repo root (Part 1 creates it)
- [ ] Your gate **exits with code 0 for PASS and 1 for BLOCKED**, so it chains with `&&`
- [ ] Show a clear **before** (attack works) and **after** (your gate blocks it, then the fix passes)
- [ ] Everything runs **locally** (`127.0.0.1`); no real or third-party systems
- [ ] Add your section to `README.md` (copy the style of the Part 1 section)
- [ ] If you add a new package to `app/requirements.txt`, also add it to
      `part1_inventory/approved_components.json`, or Gate 1 will block it.
      Tell Habiba when you do this.

**Part 2 · Vulnerability scan (suggested plan)**
- [ ] Start state: `app/requirements.txt` already has the vulnerable `pillow==10.0.0` (CVE-2023-4863)
- [ ] Script reads `sbom.cdx.json` and checks each package version against vulnerability data
      (OSV; keep an offline copy of the data in your folder so the demo works without internet)
- [ ] Block anything **High** or in CISA's **KEV** list
- [ ] After: `pip install -r app/requirements-patched.txt` (Pillow 13.0.0), regenerate the SBOM, rescan → PASS

**Part 3 · Sign & verify (suggested plan)**
- [ ] Generate a key pair with Python (`cryptography` library, Ed25519)
- [ ] Package the app (for example a `.tar.gz`), then sign the package **and** `sbom.cdx.json`
- [ ] Write a small provenance file: which commit, which builder, the SHA-256 of the package
- [ ] Before: a tampered package deploys anyway. After: the verifier rejects it, and the original passes
- [ ] **Never commit the private key.** `*.key` is already in `.gitignore`; keep it that way

## 5. Upload your work to GitHub (VS Code, no commands needed)

Do this whenever something works, not only at the end.

- [ ] **Get the latest first:** Source Control → **⋯** menu → **Pull**
- [ ] Your changed files appear under **Changes** in the Source Control panel
- [ ] Check the list: there should be **no** `.venv`, `STOLEN.txt`, `sbom.cdx.json` or `.key` files.
      If you see any, stop and ask before continuing.
- [ ] Type a short message in the box at the top, e.g. `Part 2: add scan gate`
- [ ] Click **Commit** (if asked "stage all changes?", click **Yes**)
- [ ] Click **Sync Changes** (this uploads your commit)
- [ ] Open the repo on github.com and check that your files are there

**No GitHub account or stuck?** Zip your folder and send it to Habiba, who will upload it.
(Your own commits are better, though: they prove your contribution.)

## 6. For the report (send to Habiba by the deadline)

- [ ] Your name, ID, and the tasks you did (for the **Planning & Tasks Contribution** table; it is **required**)
- [ ] Your section, **written in your own words** (TA rule: AI may help with code,
      but the explanation must be ours and short): what the attack is, how your
      defense works, implementation steps, results
- [ ] Screenshots: the attack working (before), your gate blocking it, the fix passing (after)
- [ ] Your references (links you used)

## 7. Before discussion day

- [ ] Everyone runs **all three parts** from a fresh clone, on their own laptop
- [ ] Practise your 5 minutes: explain the attack, run before → blocked → fixed, explain your code
- [ ] Be ready to change something live (e.g. a threshold or a version) and explain any line
- [ ] Bring a charger, and have a backup laptop ready with everything already installed

**Demo order:** Habiba (Gate 1) → Part 2 (Gate 2, uses Habiba's SBOM) → Part 3 (Gate 3) → deploy
