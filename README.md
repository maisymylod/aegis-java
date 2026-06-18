# aegis-java: a cross-language parity port of the Heliosnet command-authentication core

[![CI](https://github.com/maisymylod/aegis-java/actions/workflows/ci.yml/badge.svg)](https://github.com/maisymylod/aegis-java/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A faithful Java 11 port of the cryptographic command-authentication core from the
`aegis` repository, the security layer of the fictional **Heliosnet** ground
system. The port is proven correct by replaying the original implementation's
behavioural test vectors and confirming the Java code reproduces every output
byte-for-byte, including deterministic Ed25519 signatures.

The original component authenticates the uplink command path: a command emitted
after a human approval gate is wrapped in a signed envelope, and a verifier
accepts it only if the signature is valid, the signing key chains to an offline
root, the key is not revoked, the timestamp is fresh, and the nonce has not been
seen before. Everything else is rejected with a reason code. This repository ports
that core to Java with identical behaviour.

## Quickstart

Requires only a JDK (Java 11+). No Gradle, Maven, or third-party jars are needed
to build and test locally; the suite is a plain `javac` + `java` harness.

```bash
make build     # compile the port + harness with javac
make test      # run the parity suite + the unit suite
make help      # list all targets
```

Optional, requires Python and the `aegis` sibling checked out next door:

```bash
make vectors   # regenerate fixtures/vectors.json from the original aegis core
make recheck   # re-verify the committed fixtures against the original core
```

## Architecture

```
  ORIGINAL (sibling: ../aegis, Python)         THIS REPO (aegis-java, Java 11)
  ------------------------------------         ------------------------------------
  aegis.crypto.keys      (Ed25519)             crypto/Ed25519.java   (RFC 8032, pure Java)
  aegis.crypto.keys      (KeyPair)             crypto/KeyPair.java
  aegis.crypto.envelope  (CommandEnvelope)     crypto/CommandEnvelope.java
  aegis.crypto.chain     (KeyCertificate)      crypto/KeyCertificate.java
  aegis.crypto.chain     (CertificateAuthority)crypto/CertificateAuthority.java
  aegis.crypto.chain     (KeyRegistry)         crypto/KeyRegistry.java
  aegis.crypto.verifier  (CommandVerifier)     crypto/CommandVerifier.java
  json.dumps(sort_keys)  (canonical bytes)     json/CanonicalJson.java
                  |                                          |
                  v                                          v
        tools/dump_vectors.py  ----writes---->  fixtures/vectors.json
        (runs the ORIGINAL code)                (language-neutral shared vectors)
                                                           |
                                                           v
                                       src/test/.../ParityTests.java
                                       (replays every vector through the Java port)
```

The signed payload in both languages is `json.dumps(payload, sort_keys=True)`
encoded as UTF-8. The Java `CanonicalJson` encoder reproduces CPython's exact
output (sorted keys, `", "` / `": "` separators, `ensure_ascii` escaping,
integral floats rendered as `1000.0`) so the bytes that get signed are identical,
and therefore so are the signatures.

## What was ported and how parity is proven

**Ported from:** the `aegis` sibling repository (`src/aegis/crypto/`), the
Ed25519 signed-command-envelope core: key derivation, signing, the
certificate-chain to an offline root, key rotation/revocation, and the command
verifier with its reason-code state machine (`ok`, `unsigned`, `bad_signature`,
`unknown_key`, `untrusted_chain`, `revoked_key`, `stale`, `replay`).

**Why this component:** it is pure, deterministic logic with no networking, no ML,
and no native dependencies. Ed25519 signing per RFC 8032 is fully deterministic,
so identical seeds and messages must produce identical signatures across
languages. That makes byte-for-byte parity a hard, checkable property rather than
a fuzzy approximation.

**How the expected outputs were produced:** `tools/dump_vectors.py` imports the
**original** Python implementation and dumps every input and expected output into
`fixtures/vectors.json`. Nothing in the fixtures is hand-written. The six vector
groups are:

| Group | What it pins down |
|---|---|
| `key_vectors` (6) | seed -> raw Ed25519 public key, including the SHA-256 seed-normalization path |
| `sign_vectors` (3) | canonical signed bytes + the deterministic signature (incl. nested/sorted params) |
| `cert_vectors` (3) | canonical certificate bytes + the offline-root signature |
| `verifier_scenarios` (7) | full envelopes -> ordered reason codes (valid, forged, unsigned, tampered, replay, stale, unknown-key) |
| `rotation_scenario` (1) | a rotated registry: the old key is `revoked_key`, the new key is `ok` |
| `untrusted_cert_scenario` (1) | a rogue-root certificate must not chain to the trusted root |

`tools/recheck_vectors.py` replays the committed fixtures back through the
**original** code as a provenance guard: if the original drifts, the fixtures no
longer match and the parity claim must be re-derived.

**How parity is asserted in Java:** `src/test/java/heliosnet/aegis/ParityTests.java`
loads `fixtures/vectors.json` and, for each group, runs the Java port and asserts
equality with the committed expected output. For signatures it goes further than
just verifying: it re-signs from the same seed in Java and asserts the signature
hex matches the Python output **byte-for-byte**, and it re-issues each certificate
and asserts the root signature matches. The latest local run:

```
PARITY OK: 6 vector groups, 38 assertions passed against the Java port
UNIT  OK: 15 assertions passed
```

## What is real vs simulated

- **Real:** the Ed25519 implementation (RFC 8032, pure Java on `BigInteger` +
  SHA-512), the canonical-JSON encoding, the certificate-chain verification, and
  the verifier's reason-code logic. These are genuine and exercised by the suite,
  and the signatures they produce match a standards-compliant library exactly.
- **Simulated for reproducibility:** key material is derived from fixed seeds so
  the demo and tests reproduce without bundling secrets. A real deployment would
  generate the offline root in an HSM and never derive it from a seed; the
  Ed25519 here is reference-style, not hardened against timing side channels.
- **Out of scope:** the original repo's networking, mutual-TLS link, and
  adversarial harness are not part of this port, which is deliberately the
  self-contained pure-logic core.

## Capabilities demonstrated

A faithful cross-language port with a hard, machine-checked correctness bar:
implementing Ed25519 (RFC 8032) from primitives in Java 11 where no built-in
EdDSA provider exists; reproducing another runtime's canonical serialization
byte-for-byte; designing language-neutral shared fixtures generated from a
reference implementation; proving behavioural parity (not just "looks similar")
with a dependency-free test harness; and wiring a reproducible one-command build
plus a CI quality gate.

## Layout

```
src/main/java/heliosnet/aegis/
  crypto/Ed25519.java             RFC 8032 Ed25519 (pure Java, no native deps)
  crypto/KeyPair.java             seed -> key material (SHA-256 normalization)
  crypto/Hex.java                 lowercase hex, matching bytes.hex()
  crypto/CommandEnvelope.java     signed command envelope + canonical signed bytes
  crypto/KeyCertificate.java      ground-station certificate
  crypto/CertificateAuthority.java offline root that issues certificates
  crypto/KeyRegistry.java         trusts the root; tracks valid/revoked certs
  crypto/CommandVerifier.java     reason-code verification state machine
  json/CanonicalJson.java         CPython json.dumps(sort_keys=True) parity encoder
  json/JsonParser.java            minimal JSON reader for the fixtures
src/test/java/heliosnet/aegis/
  ParityTests.java                replays fixtures/vectors.json through the port
  UnitTests.java                  standalone unit tests for the building blocks
fixtures/vectors.json             language-neutral shared vectors (from the original)
tools/dump_vectors.py             generates the fixtures from the original aegis core
tools/recheck_vectors.py          re-verifies the fixtures against the original core
docs/parity.md                    the parity method in detail
```

See [docs/parity.md](docs/parity.md) for the full method and the per-layer
parity argument.
