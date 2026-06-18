package heliosnet.aegis.crypto;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * Ed25519 key material derived deterministically from a seed.
 *
 * <p>Faithful port of the sibling Python {@code aegis.crypto.keys.KeyPair}: a seed
 * of exactly 32 bytes is used directly as the Ed25519 private scalar seed; any
 * other length is first reduced to 32 bytes via SHA-256. Keys are derived from
 * seeds purely so the demo and tests reproduce without bundling secret files; a
 * real deployment would generate the root key in an offline HSM (see README).
 */
public final class KeyPair {

    private final byte[] seed; // normalized 32-byte Ed25519 seed

    private KeyPair(byte[] seed) {
        this.seed = seed;
    }

    public static KeyPair fromSeed(byte[] seed) {
        byte[] material = (seed.length == 32) ? seed.clone() : sha256(seed);
        return new KeyPair(material);
    }

    public byte[] sign(byte[] message) {
        return Ed25519.sign(seed, message);
    }

    public byte[] publicKey() {
        return Ed25519.publicKeyFromSeed(seed);
    }

    public String publicHex() {
        return Hex.encode(publicKey());
    }

    private static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
