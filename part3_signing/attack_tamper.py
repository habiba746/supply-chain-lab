"""
attack_tamper.py -- Part 3 (Sign & verify), Step 5a: the ATTACKER (lab only).

Plain English: this simulates a supply-chain attack on the BUILT package.
The package was built and signed correctly, but before it is deployed an
attacker (a hacked build server, a poisoned mirror, a man in the middle)
swaps it for a modified copy: one extra line is added to app.py.

The attacker does NOT have the private key, so he cannot re-sign anything.
The malicious line is harmless: it only writes a text file inside the
deployed folder and prints a message.

Usage (run from the repository root):
    python part3_signing/attack_tamper.py
"""
import io
import sys
import tarfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
PACKAGE = HERE / "dist" / "myapp-1.0.0.tar.gz"

# The injected line (runs first when the app starts).
PAYLOAD = (b'open("ATTACKER_WAS_HERE.txt", "w").write("malicious code ran here\\n"); '
           b'print("!!! MALICIOUS CODE IS RUNNING INSIDE THE DEPLOYED APP !!!")\n')


def main():
    if not PACKAGE.exists():
        print("[attack] no package to tamper with. Run build_package.py first.")
        sys.exit(1)

    # 1. Read every file out of the package.
    members = []
    with tarfile.open(PACKAGE) as tar:
        for member in tar.getmembers():
            members.append((member, tar.extractfile(member).read()))

    # 2. Write the package back, with the malicious line added to app.py.
    with tarfile.open(PACKAGE, "w:gz") as tar:
        for member, data in members:
            if member.name == "myapp/app.py":
                data = PAYLOAD + data
                member.size = len(data)
            tar.addfile(member, io.BytesIO(data))

    print("[attack] the package was modified after it was built and signed")
    print("[attack] injected 1 malicious line into myapp/app.py")
    print("[attack] signatures and provenance were NOT touched (no private key)")


if __name__ == "__main__":
    main()