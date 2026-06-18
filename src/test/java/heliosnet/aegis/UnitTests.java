package heliosnet.aegis;

import heliosnet.aegis.crypto.Ed25519;
import heliosnet.aegis.crypto.Hex;
import heliosnet.aegis.crypto.KeyPair;
import heliosnet.aegis.json.CanonicalJson;
import heliosnet.aegis.json.JsonParser;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Standalone unit tests for the port's building blocks, independent of the
 * fixtures. These guard the canonical-JSON encoding rules, hex round-trip, the
 * sha256 seed-normalization path, and Ed25519 sign/verify and tamper rejection.
 */
public final class UnitTests {

    private int checks = 0;

    public static void main(String[] args) {
        UnitTests t = new UnitTests();
        t.canonicalJsonMatchesPythonRules();
        t.jsonRoundTrip();
        t.hexRoundTrip();
        t.shortSeedIsSha256Normalized();
        t.signSelfVerifyAndTamper();
        System.out.printf("UNIT OK: %d assertions passed%n", t.checks);
    }

    private void canonicalJsonMatchesPythonRules() {
        // Keys sorted, ", " and ": " separators, integral double -> .0, bool/array.
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("z_last", true);
        m.put("a_first", 1L);
        Map<String, Object> nested = new LinkedHashMap<>();
        nested.put("b", 2L);
        nested.put("a", java.util.Arrays.asList(3L, 2L, 1L));
        m.put("nested", nested);
        String got = CanonicalJson.dumps(m);
        String expected =
                "{\"a_first\": 1, \"nested\": {\"a\": [3, 2, 1], \"b\": 2}, \"z_last\": true}";
        eq(expected, got, "canonical nested object");

        Map<String, Object> f = new LinkedHashMap<>();
        f.put("issued_at", 1000.0);
        eq("{\"issued_at\": 1000.0}", CanonicalJson.dumps(f), "integral double -> .0");

        // ensure_ascii escaping of a non-ASCII char.
        eq("\"\\u00e9\"", CanonicalJson.dumps("é"), "ensure_ascii escape");
    }

    @SuppressWarnings("unchecked")
    private void jsonRoundTrip() {
        String src = "{\"a\": [1, 2.5, true, null, \"x\"], \"b\": {\"c\": 3}}";
        Object parsed = JsonParser.parse(src);
        Map<String, Object> m = (Map<String, Object>) parsed;
        List<Object> a = (List<Object>) m.get("a");
        eqObj(1L, a.get(0), "long element");
        eqObj(2.5, a.get(1), "double element");
        eqObj(Boolean.TRUE, a.get(2), "bool element");
        truth(a.get(3) == null, "null element");
        eqObj("x", a.get(4), "string element");
    }

    private void hexRoundTrip() {
        byte[] b = {0x00, (byte) 0xff, 0x10, 0x7e};
        eq("00ff107e", Hex.encode(b), "hex encode");
        truth(java.util.Arrays.equals(b, Hex.decode("00ff107e")), "hex decode");
    }

    private void shortSeedIsSha256Normalized() {
        // Matches the fixture "short-seed" label (b"evil"*8 -> sha256 path).
        byte[] seed = "evilevilevilevilevilevilevilevil".getBytes(StandardCharsets.UTF_8);
        // 32 bytes exactly, so used directly:
        truth(seed.length == 32, "evil*8 is 32 bytes (direct path)");
        // A non-32 seed must go through sha256 without throwing.
        KeyPair kp = KeyPair.fromSeed("short".getBytes(StandardCharsets.UTF_8));
        truth(kp.publicHex().length() == 64, "derived public key is 32 bytes");
    }

    private void signSelfVerifyAndTamper() {
        byte[] seed = "aegis-offline-root-key-seed-0001".getBytes(StandardCharsets.UTF_8);
        byte[] pub = Ed25519.publicKeyFromSeed(seed);
        byte[] msg = "hello heliosnet".getBytes(StandardCharsets.UTF_8);
        byte[] sig = Ed25519.sign(seed, msg);
        truth(Ed25519.verify(pub, sig, msg), "self sign/verify");

        byte[] tampered = msg.clone();
        tampered[0] ^= 0x01;
        truth(!Ed25519.verify(pub, sig, tampered), "tampered message rejected");

        byte[] badSig = sig.clone();
        badSig[0] ^= 0x01;
        truth(!Ed25519.verify(pub, badSig, msg), "tampered signature rejected");
    }

    private void eq(String expected, String actual, String what) {
        checks++;
        if (!expected.equals(actual)) {
            throw new AssertionError("FAIL (" + what + ")\n exp: " + expected + "\n got: " + actual);
        }
    }

    private void eqObj(Object expected, Object actual, String what) {
        checks++;
        if (!expected.equals(actual)) {
            throw new AssertionError("FAIL (" + what + ") exp=" + expected + " got=" + actual);
        }
    }

    private void truth(boolean cond, String what) {
        checks++;
        if (!cond) {
            throw new AssertionError("FAIL (" + what + ")");
        }
    }
}
