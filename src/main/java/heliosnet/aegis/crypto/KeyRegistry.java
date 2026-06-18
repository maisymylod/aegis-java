package heliosnet.aegis.crypto;

import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * Trusts the offline root public key; tracks valid and revoked certificates.
 * Faithful port of the sibling Python {@code aegis.crypto.chain.KeyRegistry}.
 *
 * <p>A certificate may be added only if it chains to the trusted root; a rogue
 * certificate signed by a different root is rejected with an exception, exactly
 * as in the original.
 */
public final class KeyRegistry {

    private final byte[] rootPublic;
    private final Map<String, KeyCertificate> certs = new LinkedHashMap<>();
    private final Set<String> revoked = new HashSet<>();

    public KeyRegistry(String rootPublicHex) {
        this.rootPublic = Hex.decode(rootPublicHex);
    }

    public void add(KeyCertificate cert) {
        if (!chainsToRoot(cert)) {
            throw new IllegalArgumentException(
                    "certificate " + cert.keyId + " does not chain to the trusted root");
        }
        certs.put(cert.keyId, cert);
    }

    public void revoke(String keyId) {
        revoked.add(keyId);
    }

    public boolean isRevoked(String keyId) {
        return revoked.contains(keyId);
    }

    public KeyCertificate get(String keyId) {
        return certs.get(keyId);
    }

    private boolean chainsToRoot(KeyCertificate cert) {
        if (cert.rootSignatureHex == null || cert.rootSignatureHex.isEmpty()) {
            return false;
        }
        return Ed25519.verify(
                rootPublic, Hex.decode(cert.rootSignatureHex), cert.signedBytes());
    }

    public boolean trusts(KeyCertificate cert) {
        return chainsToRoot(cert) && !isRevoked(cert.keyId);
    }
}
