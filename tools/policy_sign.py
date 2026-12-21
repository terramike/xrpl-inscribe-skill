#!/usr/bin/env python3
"""policy_sign — Mike's OFFLINE signing helper for xrpl-inscribe policy
proposals (FIX-SPEC-V021 / audit H-03).

Run this on a machine/terminal Mike controls, with the policy private
key he holds (password manager / paper). It signs the canonical form
of a proposal file produced by `inscribe-run policy-propose` / `live`
and prints the signature hex. The agent then installs it with
`inscribe-run policy-install --signature <hex>` — installation verifies
the signature against the installed public key, so a signature made
with any other key is worthless.

Key file format (JSON): {"private_key_hex": "<64 hex chars>"}
(a raw 64-char hex file also works). The key never leaves this helper.

Usage:
  python3 tools/policy_sign.py --key-file mike-policy-key.json \
      --payload ~/.inscribe/policy.proposal.json
"""
import argparse, json, sys, os
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
from xrpl_inscribe import canonical_json

def main():
    ap = argparse.ArgumentParser(prog="policy_sign")
    ap.add_argument("--key-file", required=True)
    ap.add_argument("--payload", required=True,
                    help="proposal file ({\"policy\": {...}}) from inscribe-run")
    args = ap.parse_args()
    raw = open(args.key_file).read().strip()
    try:
        priv_hex = json.loads(raw)["private_key_hex"]
    except Exception:
        priv_hex = raw
    proposal = json.load(open(args.payload))
    policy = proposal["policy"] if "policy" in proposal else proposal
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey)
    sk = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(priv_hex))
    sig = sk.sign(canonical_json(policy)).hex()
    print(f"policy canonical sha256: "
          f"{__import__('hashlib').sha256(canonical_json(policy)).hexdigest()}")
    print(f"signature: {sig}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
