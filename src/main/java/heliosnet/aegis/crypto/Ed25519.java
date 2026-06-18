package heliosnet.aegis.crypto;

import java.math.BigInteger;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;

/**
 * Pure-Java Ed25519 (RFC 8032) signing and verification.
 *
 * <p>Java 11 ships no built-in EdDSA provider (that arrived in Java 15), so this
 * class implements the reference algorithm directly on top of {@link BigInteger}
 * and SHA-512. It is intentionally a faithful, readable port of the RFC 8032
 * reference rather than a constant-time production implementation: the goal of
 * this repository is byte-for-byte behavioural parity with the sibling Python
 * core, whose signatures come from a standards-compliant library. Because
 * Ed25519 signing is fully deterministic, identical seeds and messages must
 * yield identical signatures across both implementations.
 */
public final class Ed25519 {

    private Ed25519() {}

    // Curve constant 2^255 - 19.
    private static final BigInteger P =
            BigInteger.TWO.pow(255).subtract(BigInteger.valueOf(19));
    // Group order L = 2^252 + 27742317777372353535851937790883648493.
    private static final BigInteger L =
            BigInteger.TWO.pow(252)
                    .add(new BigInteger("27742317777372353535851937790883648493"));
    private static final BigInteger D =
            BigInteger.valueOf(-121665)
                    .multiply(inverse(BigInteger.valueOf(121666)))
                    .mod(P);
    // I = sqrt(-1) mod p.
    private static final BigInteger I =
            BigInteger.TWO.modPow(P.subtract(BigInteger.ONE).divide(BigInteger.valueOf(4)), P);

    // Base point B.
    private static final BigInteger BY =
            BigInteger.valueOf(4).multiply(inverse(BigInteger.valueOf(5))).mod(P);
    private static final BigInteger BX = recoverX(BY, false);
    private static final BigInteger[] B = {BX, BY};

    private static final int B_BITS = 256;

    private static MessageDigest sha512() {
        try {
            return MessageDigest.getInstance("SHA-512");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-512 unavailable", e);
        }
    }

    private static byte[] sha512(byte[] m) {
        return sha512().digest(m);
    }

    private static BigInteger inverse(BigInteger x) {
        return x.modInverse(P);
    }

    /** Recover the x coordinate for a y value; useStored chooses the sign bit. */
    private static BigInteger recoverX(BigInteger y, boolean signBit) {
        BigInteger y2 = y.multiply(y).mod(P);
        BigInteger u = y2.subtract(BigInteger.ONE).mod(P);
        BigInteger v = D.multiply(y2).add(BigInteger.ONE).mod(P);
        BigInteger uv3 = u.multiply(v.modPow(BigInteger.valueOf(3), P)).mod(P);
        BigInteger uv7 = u.multiply(v.modPow(BigInteger.valueOf(7), P)).mod(P);
        BigInteger x = uv3.multiply(uv7.modPow(
                P.subtract(BigInteger.valueOf(5)).divide(BigInteger.valueOf(8)), P)).mod(P);
        // Check x^2 * v == u.
        BigInteger vxx = v.multiply(x).multiply(x).mod(P);
        if (!vxx.equals(u.mod(P))) {
            if (vxx.equals(u.negate().mod(P))) {
                x = x.multiply(I).mod(P);
            } else {
                return null;
            }
        }
        if (x.testBit(0) != signBit) {
            x = P.subtract(x);
        }
        return x;
    }

    // Edwards curve point addition on extended-free affine coordinates.
    private static BigInteger[] edwardsAdd(BigInteger[] p, BigInteger[] q) {
        BigInteger x1 = p[0], y1 = p[1], x2 = q[0], y2 = q[1];
        BigInteger dxxyy = D.multiply(x1).multiply(x2).multiply(y1).multiply(y2).mod(P);
        BigInteger x3 = x1.multiply(y2).add(x2.multiply(y1))
                .multiply(inverse(BigInteger.ONE.add(dxxyy))).mod(P);
        BigInteger y3 = y1.multiply(y2).add(x1.multiply(x2))
                .multiply(inverse(BigInteger.ONE.subtract(dxxyy))).mod(P);
        return new BigInteger[] {x3, y3};
    }

    private static BigInteger[] scalarMul(BigInteger[] point, BigInteger e) {
        BigInteger[] result = {BigInteger.ZERO, BigInteger.ONE}; // neutral element
        BigInteger[] addend = point;
        while (e.signum() > 0) {
            if (e.testBit(0)) {
                result = edwardsAdd(result, addend);
            }
            addend = edwardsAdd(addend, addend);
            e = e.shiftRight(1);
        }
        return result;
    }

    private static BigInteger fromLittleEndian(byte[] b) {
        byte[] be = new byte[b.length + 1];
        for (int i = 0; i < b.length; i++) {
            be[b.length - i] = b[i];
        }
        return new BigInteger(be);
    }

    private static byte[] toLittleEndian(BigInteger n, int len) {
        byte[] out = new byte[len];
        byte[] be = n.toByteArray();
        // Strip a possible sign byte and copy little-endian.
        int j = 0;
        for (int i = be.length - 1; i >= 0 && j < len; i--, j++) {
            out[j] = be[i];
        }
        return out;
    }

    private static byte[] encodePoint(BigInteger[] point) {
        byte[] y = toLittleEndian(point[1], 32);
        if (point[0].testBit(0)) {
            y[31] |= (byte) 0x80;
        }
        return y;
    }

    /** Derive the 32-byte raw public key from a 32-byte seed. */
    public static byte[] publicKeyFromSeed(byte[] seed) {
        if (seed.length != 32) {
            throw new IllegalArgumentException("seed must be 32 bytes");
        }
        byte[] h = sha512(seed);
        BigInteger a = clampScalar(h);
        BigInteger[] aB = scalarMul(B, a);
        return encodePoint(aB);
    }

    private static BigInteger clampScalar(byte[] h) {
        byte[] lower = Arrays.copyOfRange(h, 0, 32);
        lower[0] &= (byte) 0xF8;
        lower[31] &= (byte) 0x7F;
        lower[31] |= (byte) 0x40;
        return fromLittleEndian(lower);
    }

    /** Sign a message with a 32-byte seed, returning a 64-byte signature. */
    public static byte[] sign(byte[] seed, byte[] message) {
        if (seed.length != 32) {
            throw new IllegalArgumentException("seed must be 32 bytes");
        }
        byte[] h = sha512(seed);
        BigInteger a = clampScalar(h);
        byte[] prefix = Arrays.copyOfRange(h, 32, 64);
        byte[] publicKey = encodePoint(scalarMul(B, a));

        BigInteger r = fromLittleEndian(sha512(concat(prefix, message))).mod(L);
        BigInteger[] rB = scalarMul(B, r);
        byte[] rEnc = encodePoint(rB);

        BigInteger k = fromLittleEndian(sha512(concat(rEnc, publicKey, message))).mod(L);
        BigInteger s = r.add(k.multiply(a)).mod(L);

        return concat(rEnc, toLittleEndian(s, 32));
    }

    /** Verify a 64-byte signature against a 32-byte raw public key. */
    public static boolean verify(byte[] publicKey, byte[] signature, byte[] message) {
        if (publicKey.length != 32 || signature.length != 64) {
            return false;
        }
        try {
            byte[] rEnc = Arrays.copyOfRange(signature, 0, 32);
            byte[] sEnc = Arrays.copyOfRange(signature, 32, 64);
            BigInteger s = fromLittleEndian(sEnc);
            if (s.compareTo(L) >= 0) {
                return false;
            }
            BigInteger[] aPoint = decodePoint(publicKey);
            BigInteger[] rPoint = decodePoint(rEnc);
            if (aPoint == null || rPoint == null) {
                return false;
            }
            BigInteger k = fromLittleEndian(sha512(concat(rEnc, publicKey, message))).mod(L);
            BigInteger[] sB = scalarMul(B, s);
            BigInteger[] rhs = edwardsAdd(rPoint, scalarMul(aPoint, k));
            return sB[0].equals(rhs[0]) && sB[1].equals(rhs[1]);
        } catch (RuntimeException e) {
            return false;
        }
    }

    private static BigInteger[] decodePoint(byte[] enc) {
        byte[] yBytes = enc.clone();
        boolean signBit = (yBytes[31] & 0x80) != 0;
        yBytes[31] &= (byte) 0x7F;
        BigInteger y = fromLittleEndian(yBytes);
        if (y.compareTo(P) >= 0) {
            return null;
        }
        BigInteger x = recoverX(y, signBit);
        if (x == null) {
            return null;
        }
        return new BigInteger[] {x, y};
    }

    private static byte[] concat(byte[]... parts) {
        int n = 0;
        for (byte[] p : parts) {
            n += p.length;
        }
        byte[] out = new byte[n];
        int o = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, out, o, p.length);
            o += p.length;
        }
        return out;
    }
}
