package heliosnet.aegis.crypto;

import heliosnet.aegis.json.CanonicalJson;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * A ground-station key certificate signed by the offline root. Faithful port of
 * the sibling Python {@code aegis.crypto.chain.KeyCertificate}.
 *
 * <p>The signed payload covers everything but the root signature, sorted-key
 * canonical JSON, so a verifier can confirm a signing key chains back to the
 * trusted root.
 */
public final class KeyCertificate {

    public final String keyId; // "<ground_station_id>:v<version>"
    public final String groundStationId;
    public final String publicKeyHex;
    public final long version;
    public final String rootSignatureHex;

    public KeyCertificate(
            String keyId,
            String groundStationId,
            String publicKeyHex,
            long version,
            String rootSignatureHex) {
        this.keyId = keyId;
        this.groundStationId = groundStationId;
        this.publicKeyHex = publicKeyHex;
        this.version = version;
        this.rootSignatureHex = (rootSignatureHex == null) ? "" : rootSignatureHex;
    }

    public byte[] signedBytes() {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("key_id", keyId);
        payload.put("ground_station_id", groundStationId);
        payload.put("public_key_hex", publicKeyHex);
        payload.put("version", version);
        return CanonicalJson.dumps(payload).getBytes(StandardCharsets.UTF_8);
    }

    public KeyCertificate withRootSignature(String sigHex) {
        return new KeyCertificate(keyId, groundStationId, publicKeyHex, version, sigHex);
    }

    public static KeyCertificate fromMap(Map<String, Object> d) {
        return new KeyCertificate(
                (String) d.get("key_id"),
                (String) d.get("ground_station_id"),
                (String) d.get("public_key_hex"),
                ((Number) d.get("version")).longValue(),
                (String) d.getOrDefault("root_signature_hex", ""));
    }

    public static String makeKeyId(String groundStationId, long version) {
        return groundStationId + ":v" + version;
    }
}
