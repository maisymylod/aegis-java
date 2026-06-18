"""Re-verify the committed fixtures against the ORIGINAL aegis implementation.

This is the provenance check: it loads ``fixtures/vectors.json`` and replays every
vector through the original Python crypto core, asserting the committed expected
outputs still hold. If the original implementation ever drifts, this fails, which
means the Java parity claim must be re-derived rather than silently trusted.

    python3 tools/recheck_vectors.py --aegis-src ../aegis/src
"""
from __future__ import annotations

import argparse
import json
import sys


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--aegis-src", default="../aegis/src")
    ap.add_argument("--fixtures", default="fixtures/vectors.json")
    args = ap.parse_args()
    sys.path.insert(0, args.aegis_src)

    from aegis.crypto.chain import CertificateAuthority, KeyCertificate, KeyRegistry
    from aegis.crypto.envelope import CommandEnvelope
    from aegis.crypto.keys import KeyPair
    from aegis.crypto.verifier import CommandVerifier

    v = json.load(open(args.fixtures))
    checks = 0

    # 1) key vectors
    for kv in v["key_vectors"]:
        seed = bytes.fromhex(kv["seed_hex"])
        assert KeyPair.from_seed(seed).public_hex() == kv["public_key_hex"], kv["label"]
        checks += 1

    # 2) sign vectors: canonical bytes + verifiable signature
    for sv in v["sign_vectors"]:
        env = CommandEnvelope.from_dict({**sv["envelope"], "signature_hex": ""})
        assert env.signed_bytes().decode("utf-8") == sv["signed_bytes_utf8"]
        from aegis.crypto.keys import public_from_hex, verify

        pub = public_from_hex(sv["public_key_hex"])
        assert verify(pub, bytes.fromhex(sv["signature_hex"]), env.signed_bytes())
        checks += 1

    # 3) cert vectors
    for cv in v["cert_vectors"]:
        cert = KeyCertificate.from_dict(cv["cert"])
        assert cert.signed_bytes().decode("utf-8") == cv["signed_bytes_utf8"]
        from aegis.crypto.keys import public_from_hex, verify

        root_pub = public_from_hex(cv["root_public_key_hex"])
        assert verify(root_pub, bytes.fromhex(cert.root_signature_hex), cert.signed_bytes())
        checks += 1

    # 4) verifier scenarios
    def build_registry(reg_block):
        reg = KeyRegistry(reg_block["root_public_hex"])
        for c in reg_block["certs"]:
            reg.add(KeyCertificate.from_dict(c))
        for kid in reg_block["revoked"]:
            reg.revoke(kid)
        return reg

    # Reuse the deterministic demo hierarchy for the simple scenarios.
    from aegis.crypto import build_hierarchy

    for sc in v["verifier_scenarios"]:
        h = build_hierarchy()
        ver = CommandVerifier(h.registry, clock=lambda c=sc["verify_clock"]: c)
        results = [ver.verify(CommandEnvelope.from_dict(e)).reason for e in sc["envelopes"]]
        if "expected" in sc:
            assert results == sc["expected"], (sc["name"], results)
        else:
            for got, allowed in zip(results, sc["expected_in"]):
                assert got in allowed, (sc["name"], got)
        checks += 1

    # 5) rotation scenario
    rs = v["rotation_scenario"]
    reg = build_registry(rs["registry"])
    ver = CommandVerifier(reg, clock=lambda c=rs["verify_clock"]: c)
    assert ver.verify(CommandEnvelope.from_dict(rs["old_envelope"])).reason == rs["expected_old"]
    assert ver.verify(CommandEnvelope.from_dict(rs["new_envelope"])).reason == rs["expected_new"]
    checks += 1

    # 6) untrusted cert scenario
    uc = v["untrusted_cert_scenario"]
    reg = KeyRegistry(uc["trusted_root_public_hex"])
    try:
        reg.add(KeyCertificate.from_dict(uc["rogue_cert"]))
        raise AssertionError("rogue cert unexpectedly chained to the trusted root")
    except ValueError:
        pass
    checks += 1

    print(f"recheck OK: {checks} vector groups re-verified against the original")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
