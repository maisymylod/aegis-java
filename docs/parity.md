# Parity method

This document records exactly how the Java port is shown to behave identically to
the original Python command-authentication core in the `aegis` sibling, and why
the proof is strong rather than cosmetic.

## The chain of trust for the parity claim

```
ORIGINAL Python core (../aegis/src/aegis/crypto)
        |
        | tools/dump_vectors.py imports and runs the ORIGINAL code
        v
fixtures/vectors.json   (inputs + expected outputs, all machine-generated)
        |                         |
        | recheck_vectors.py      | ParityTests.java
        | replays through the     | replays through the
        | ORIGINAL (provenance)   | JAVA port (parity)
        v                         v
   still matches              matches byte-for-byte
```

Two independent consumers read the same fixtures. `recheck_vectors.py` guarantees
the fixtures still reflect the original implementation (provenance). `ParityTests`
guarantees the Java port reproduces them (parity). Neither side hand-writes an
expected value.

## Why byte-for-byte parity is achievable here

1. **Ed25519 signing is deterministic (RFC 8032).** The per-message nonce is
   derived as `SHA-512(prefix || message)`, not drawn from a random source. Given
   the same seed and message, the signature is fixed. So a correct Java
   implementation must emit the exact same 64-byte signature as the Python
   `cryptography` library, and the port asserts this (`re-signed == fixture`),
   not merely that the signature verifies.

2. **The signed payload is canonical.** Both languages sign
   `json.dumps(payload, sort_keys=True).encode("utf-8")`. The risk in a port is
   that the JSON bytes differ (key order, separators, float formatting, escaping),
   which would silently change every signature. `CanonicalJson.java` reproduces
   CPython's default encoding precisely:
   - keys sorted lexicographically;
   - `", "` between items and `": "` after each key;
   - `ensure_ascii=True` escaping (non-ASCII becomes `\uXXXX`);
   - integral floats printed with a trailing `.0` (the envelope timestamp is the
     float `1000.0`, never the int `1000`).
   The nested/sorted `params` sign vector exercises all of these at once, and the
   `signed_bytes_utf8` field in the fixtures pins the exact bytes.

3. **The verifier is a pure state machine.** Its only inputs are the registry, an
   injected clock, and the envelopes. The fixtures drive ordered `verify()` calls
   so stateful behaviour (replay nonce consumption, rotation revocation) is part
   of the vector, and the reason codes are asserted in order.

## Per-layer parity argument

| Layer | Parity assertion in `ParityTests` |
|---|---|
| Key derivation | derived public-key hex equals the fixture, across the direct-seed and SHA-256-normalized-seed paths |
| Canonical bytes | `signedBytes()` UTF-8 equals the fixture `signed_bytes_utf8`, including nested sorted params |
| Signing | a Java re-sign from the same seed equals the Python signature hex byte-for-byte, and the fixture signature verifies under the Java verifier |
| Certificates | `signedBytes()` matches, the root signature verifies, and a Java re-issue from the root + signing seeds reproduces the root signature byte-for-byte |
| Verifier | ordered reason codes match across valid / forged / unsigned / tampered / replay / stale / unknown-key scenarios |
| Rotation | replaying the captured rotated registry yields `revoked_key` for the old key and `ok` for the new key |
| Untrusted root | adding a rogue-root certificate to a registry throws, exactly as the original raises `ValueError` |

## Reproducing from scratch

```bash
# 1. (optional) regenerate the fixtures from the original core
make vectors AEGIS_SRC=../aegis/src

# 2. (optional) prove the fixtures still match the original
make recheck AEGIS_SRC=../aegis/src

# 3. build the Java port and run the parity + unit suites
make test
```

The original Python tests themselves (`../aegis/tests/test_crypto.py`) pass under
`PYTHONPATH=src pytest`; the nine behaviours they assert are the same behaviours
encoded as the shared vectors here.
