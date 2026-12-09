"""
verify.py -- Part 3 (Sign & verify): the VERIFY stage of the team pipeline.

Called by:  python pipeline.py deploy     (before the app is started)

It runs Gate 3 (verify_gate.py): signatures, hashes and the trusted builder.
Exit code 0 = PASS, 1 = BLOCKED, so the pipeline stops if the release was
tampered with.
"""
import sys

from signing_env import run_script

if __name__ == "__main__":
    sys.exit(run_script("verify_gate.py"))