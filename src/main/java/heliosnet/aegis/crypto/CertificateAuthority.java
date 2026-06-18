package heliosnet.aegis.crypto;

/**
 * Holds the offline root key and issues ground-station certificates. Faithful
 * port of the sibling Python {@code aegis.crypto.chain.CertificateAuthority}.
 */
public final class CertificateAuthority {

    private final KeyPair root;

    public CertificateAuthority(KeyPair root) {
        this.root = root;
    }

    public String rootPublicHex() {
        return root.publicHex();
    }

    public KeyCertificate issue(String groundStationId, KeyPair signingKey, long version) {
        KeyCertificate cert =
                new KeyCertificate(
                        KeyCertificate.makeKeyId(groundStationId, version),
                        groundStationId,
                        signingKey.publicHex(),
                        version,
                        "");
        byte[] sig = root.sign(cert.signedBytes());
        return cert.withRootSignature(Hex.encode(sig));
    }
}
