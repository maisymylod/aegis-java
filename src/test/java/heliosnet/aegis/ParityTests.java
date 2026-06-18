package heliosnet.aegis;

import heliosnet.aegis.crypto.CertificateAuthority;
import heliosnet.aegis.crypto.CommandEnvelope;
import heliosnet.aegis.crypto.CommandVerifier;
import heliosnet.aegis.crypto.Ed25519;
import heliosnet.aegis.crypto.Hex;
import heliosnet.aegis.crypto.KeyCertificate;
import heliosnet.aegis.crypto.KeyPair;
import heliosnet.aegis.crypto.KeyRegistry;
import heliosnet.aegis.json.CanonicalJson;
import heliosnet.aegis.json.JsonParser;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.Map;

/**
 * Dependency-free parity test runner.
 *
 * <p>Loads the language-neutral fixtures produced by the original Python core
 * ({@code fixtures/vectors.json}) and asserts the Java port reproduces every
 * value byte-for-byte: derived public keys, canonical signed bytes, deterministic
 * signatures, certificate signatures, and the full verifier reason-code state
 * machine (including replay, rotation/revocation, staleness, and untrusted-root
 * rejection).
 */
public final class ParityTests {

    private int checks = 0;
    private int groups = 0;

    public static void main(String[] args) throws Exception {
        String fixturesPath = args.length > 0 ? args[0] : "fixtures/vectors.json";
        ParityTests t = new ParityTests();
        t.run(fixturesPath);
        System.out.printf(
                "PARITY OK: %d vector groups, %d assertions passed against the Java port%n",
                t.groups, t.checks);
    }

    @SuppressWarnings("unchecked")
    private void run(String fixturesPath) throws IOException {
        String json = new String(Files.readAllBytes(resolve(fixturesPath)), StandardCharsets.UTF_8);
        Map<String, Object> v = (Map<String, Object>) JsonParser.parse(json);

        testKeyVectors((List<Object>) v.get("key_vectors"));
        testSignVectors((List<Object>) v.get("sign_vectors"));
        testCertVectors((List<Object>) v.get("cert_vectors"));
        testVerifierScenarios((List<Object>) v.get("verifier_scenarios"));
        testRotation((Map<String, Object>) v.get("rotation_scenario"));
        testUntrustedCert((Map<String, Object>) v.get("untrusted_cert_scenario"));
    }

    // --- 1) key derivation -----------------------------------------------------
    @SuppressWarnings("unchecked")
    private void testKeyVectors(List<Object> vectors) {
        for (Object o : vectors) {
            Map<String, Object> kv = (Map<String, Object>) o;
            byte[] seed = Hex.decode((String) kv.get("seed_hex"));
            String got = KeyPair.fromSeed(seed).publicHex();
            assertEq((String) kv.get("public_key_hex"), got, "key_vector " + kv.get("label"));
        }
        groups++;
        System.out.println("  [ok] key derivation vectors: " + vectors.size());
    }

    // --- 2) canonical bytes + deterministic signatures -------------------------
    @SuppressWarnings("unchecked")
    private void testSignVectors(List<Object> vectors) {
        for (Object o : vectors) {
            Map<String, Object> sv = (Map<String, Object>) o;
            CommandEnvelope env =
                    CommandEnvelope.fromMap((Map<String, Object>) sv.get("envelope"));
            String signedBytes = new String(env.signedBytes(), StandardCharsets.UTF_8);
            assertEq((String) sv.get("signed_bytes_utf8"), signedBytes, "signed_bytes");

            // Deterministic signature parity: re-sign from the same seed in Java
            // and assert the signature matches the Python output byte-for-byte.
            byte[] pub = Hex.decode((String) sv.get("public_key_hex"));
            byte[] sig = Hex.decode((String) sv.get("signature_hex"));
            byte[] seed = Hex.decode((String) sv.get("seed_hex"));
            String reSigned = Hex.encode(KeyPair.fromSeed(seed).sign(env.signedBytes()));
            assertEq((String) sv.get("signature_hex"), reSigned,
                    "deterministic signature re-derived in Java");
            // And the fixture signature must verify under the Java verifier.
            assertTrue(
                    Ed25519.verify(pub, sig, env.signedBytes()),
                    "fixture signature must verify under Java Ed25519");
        }
        groups++;
        System.out.println("  [ok] signing / canonical-bytes vectors: " + vectors.size());
    }

    // --- 3) certificate signed bytes + root signature --------------------------
    @SuppressWarnings("unchecked")
    private void testCertVectors(List<Object> vectors) {
        for (Object o : vectors) {
            Map<String, Object> cv = (Map<String, Object>) o;
            KeyCertificate cert =
                    KeyCertificate.fromMap((Map<String, Object>) cv.get("cert"));
            String signedBytes = new String(cert.signedBytes(), StandardCharsets.UTF_8);
            assertEq((String) cv.get("signed_bytes_utf8"), signedBytes, "cert signed_bytes");

            byte[] rootPub = Hex.decode((String) cv.get("root_public_key_hex"));
            assertTrue(
                    Ed25519.verify(
                            rootPub, Hex.decode(cert.rootSignatureHex), cert.signedBytes()),
                    "root signature must verify under Java Ed25519");

            // Re-issue the certificate in Java from the same root + signing seeds
            // and assert the resulting root signature matches byte-for-byte.
            KeyPair root = KeyPair.fromSeed(Hex.decode((String) cv.get("root_seed_hex")));
            KeyPair signing = KeyPair.fromSeed(Hex.decode((String) cv.get("signing_seed_hex")));
            CertificateAuthority ca = new CertificateAuthority(root);
            KeyCertificate reissued = ca.issue(cert.groundStationId, signing, cert.version);
            assertEq(cert.rootSignatureHex, reissued.rootSignatureHex,
                    "re-issued cert root signature matches");
            assertEq(cert.keyId, reissued.keyId, "re-issued cert key_id matches");
        }
        groups++;
        System.out.println("  [ok] certificate vectors: " + vectors.size());
    }

    // --- 4) verifier reason-code scenarios -------------------------------------
    @SuppressWarnings("unchecked")
    private void testVerifierScenarios(List<Object> scenarios) {
        for (Object o : scenarios) {
            Map<String, Object> sc = (Map<String, Object>) o;
            String name = (String) sc.get("name");
            double clock = ((Number) sc.get("verify_clock")).doubleValue();

            // Rebuild the demo registry from the fixed config seeds, exactly as
            // build_hierarchy() does in the original.
            KeyRegistry registry = buildDemoRegistry();
            CommandVerifier ver = new CommandVerifier(registry, 120, () -> clock, 5);

            List<Object> envs = (List<Object>) sc.get("envelopes");
            String[] results = new String[envs.size()];
            for (int i = 0; i < envs.size(); i++) {
                CommandEnvelope env =
                        CommandEnvelope.fromMap((Map<String, Object>) envs.get(i));
                results[i] = ver.verify(env).reason;
            }

            if (sc.containsKey("expected")) {
                List<Object> expected = (List<Object>) sc.get("expected");
                for (int i = 0; i < expected.size(); i++) {
                    assertEq((String) expected.get(i), results[i], name + "[" + i + "]");
                }
            } else {
                List<Object> expectedIn = (List<Object>) sc.get("expected_in");
                for (int i = 0; i < expectedIn.size(); i++) {
                    List<Object> allowed = (List<Object>) expectedIn.get(i);
                    assertTrue(
                            allowed.contains(results[i]),
                            name + "[" + i + "] got " + results[i] + " not in " + allowed);
                }
            }
        }
        groups++;
        System.out.println("  [ok] verifier scenarios: " + scenarios.size());
    }

    // --- 5) rotation / revocation ----------------------------------------------
    private void testRotation(Map<String, Object> rs) {
        double clock = ((Number) rs.get("verify_clock")).doubleValue();
        KeyRegistry reg = buildRegistryFromBlock(asMap(rs.get("registry")));
        CommandVerifier ver = new CommandVerifier(reg, 120, () -> clock, 5);

        CommandEnvelope oldEnv = CommandEnvelope.fromMap(asMap(rs.get("old_envelope")));
        CommandEnvelope newEnv = CommandEnvelope.fromMap(asMap(rs.get("new_envelope")));
        assertEq((String) rs.get("expected_old"), ver.verify(oldEnv).reason, "rotation old");
        assertEq((String) rs.get("expected_new"), ver.verify(newEnv).reason, "rotation new");
        groups++;
        System.out.println("  [ok] rotation / revocation scenario");
    }

    // --- 6) untrusted root -----------------------------------------------------
    private void testUntrustedCert(Map<String, Object> uc) {
        KeyRegistry reg = new KeyRegistry((String) uc.get("trusted_root_public_hex"));
        KeyCertificate rogue = KeyCertificate.fromMap(asMap(uc.get("rogue_cert")));
        boolean rejected = false;
        try {
            reg.add(rogue);
        } catch (IllegalArgumentException e) {
            rejected = true;
        }
        assertTrue(rejected, "rogue cert must not chain to the trusted root");
        groups++;
        System.out.println("  [ok] untrusted-root rejection scenario");
    }

    // --- helpers ---------------------------------------------------------------

    /**
     * Rebuild the deterministic demo hierarchy from the same fixed seeds the
     * original config uses, so the simple verifier scenarios run against an
     * identically built registry without re-importing the fixtures' registry.
     */
    private KeyRegistry buildDemoRegistry() {
        byte[] rootSeed = "aegis-offline-root-key-seed-0001".getBytes(StandardCharsets.UTF_8);
        KeyPair root = KeyPair.fromSeed(rootSeed);
        CertificateAuthority ca = new CertificateAuthority(root);
        KeyRegistry registry = new KeyRegistry(ca.rootPublicHex());

        String[][] stations = {
            {"gs-canberra", "aegis-ground-station-canberra-01"},
            {"gs-svalbard", "aegis-ground-station-svalbard-02"},
        };
        for (String[] s : stations) {
            byte[] seed = concat(s[1].getBytes(StandardCharsets.UTF_8), new byte[] {1});
            KeyPair kp = KeyPair.fromSeed(seed);
            registry.add(ca.issue(s[0], kp, 1));
        }
        return registry;
    }

    @SuppressWarnings("unchecked")
    private KeyRegistry buildRegistryFromBlock(Map<String, Object> block) {
        KeyRegistry reg = new KeyRegistry((String) block.get("root_public_hex"));
        for (Object c : (List<Object>) block.get("certs")) {
            reg.add(KeyCertificate.fromMap(asMap(c)));
        }
        for (Object kid : (List<Object>) block.get("revoked")) {
            reg.revoke((String) kid);
        }
        return reg;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> asMap(Object o) {
        return (Map<String, Object>) o;
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = new byte[a.length + b.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    private static Path resolve(String p) {
        Path path = Paths.get(p);
        if (Files.exists(path)) {
            return path;
        }
        // Allow running from a build dir: walk up to find the fixtures.
        Path up = Paths.get("..", p);
        return Files.exists(up) ? up : path;
    }

    private void assertEq(String expected, String actual, String what) {
        checks++;
        if (!expected.equals(actual)) {
            throw new AssertionError(
                    "PARITY FAIL (" + what + ")\n  expected: " + expected + "\n  actual:   " + actual);
        }
    }

    private void assertTrue(boolean cond, String what) {
        checks++;
        if (!cond) {
            throw new AssertionError("PARITY FAIL (" + what + ")");
        }
    }
}
