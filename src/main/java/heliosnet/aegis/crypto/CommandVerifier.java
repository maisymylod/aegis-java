package heliosnet.aegis.crypto;

import java.util.HashSet;
import java.util.Set;

/**
 * Command verification: the gate on the uplink command path. Faithful port of the
 * sibling Python {@code aegis.crypto.verifier.CommandVerifier}.
 *
 * <p>A command is accepted only if its signature is valid, its key chains to the
 * trusted offline root, the key is not revoked, the timestamp is fresh, and the
 * nonce has not been seen before. Anything else is rejected with a reason code.
 * The order of checks (and the fact that the replay check runs last, so a
 * replayed-but-otherwise-valid command consumes its nonce only once) is preserved
 * exactly so the reason codes match the original.
 */
public final class CommandVerifier {

    public static final String OK = "ok";
    public static final String UNSIGNED = "unsigned";
    public static final String BAD_SIGNATURE = "bad_signature";
    public static final String UNKNOWN_KEY = "unknown_key";
    public static final String UNTRUSTED_CHAIN = "untrusted_chain";
    public static final String REVOKED_KEY = "revoked_key";
    public static final String STALE = "stale";
    public static final String REPLAY = "replay";

    /** Result of verifying one envelope: validity plus a reason code. */
    public static final class Result {
        public final boolean valid;
        public final String reason;

        public Result(boolean valid, String reason) {
            this.valid = valid;
            this.reason = reason;
        }

        public boolean rejected() {
            return !valid;
        }
    }

    /** Injectable clock so verification is deterministic in tests and demos. */
    public interface Clock {
        double now();
    }

    private final KeyRegistry registry;
    private final int ttlSeconds;
    private final Clock clock;
    private final int skewSeconds;
    private final Set<String> seenNonces = new HashSet<>();

    public CommandVerifier(KeyRegistry registry, int ttlSeconds, Clock clock, int skewSeconds) {
        this.registry = registry;
        this.ttlSeconds = ttlSeconds;
        this.clock = clock;
        this.skewSeconds = skewSeconds;
    }

    public Result verify(CommandEnvelope envelope) {
        if (envelope.signatureHex == null || envelope.signatureHex.isEmpty()) {
            return new Result(false, UNSIGNED);
        }

        KeyCertificate cert = registry.get(envelope.keyId);
        if (cert == null) {
            return new Result(false, UNKNOWN_KEY);
        }
        if (registry.isRevoked(envelope.keyId)) {
            return new Result(false, REVOKED_KEY);
        }
        if (!registry.trusts(cert)) {
            return new Result(false, UNTRUSTED_CHAIN);
        }

        byte[] publicKey = Hex.decode(cert.publicKeyHex);
        byte[] signature;
        try {
            signature = Hex.decode(envelope.signatureHex);
        } catch (IllegalArgumentException e) {
            return new Result(false, BAD_SIGNATURE);
        }
        if (!Ed25519.verify(publicKey, signature, envelope.signedBytes())) {
            return new Result(false, BAD_SIGNATURE);
        }

        double now = clock.now();
        double age = now - envelope.issuedAt;
        if (age > ttlSeconds || age < -skewSeconds) {
            return new Result(false, STALE);
        }

        // Replay check is last so a replayed-but-otherwise-valid command is caught
        // only once the nonce would actually be consumed.
        if (seenNonces.contains(envelope.nonce)) {
            return new Result(false, REPLAY);
        }
        seenNonces.add(envelope.nonce);

        return new Result(true, OK);
    }
}
