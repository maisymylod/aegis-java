package heliosnet.aegis.crypto;

import heliosnet.aegis.json.CanonicalJson;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * A signed command envelope. Faithful port of the sibling Python
 * {@code aegis.crypto.envelope.CommandEnvelope}.
 *
 * <p>A command emitted after a human approval gate is wrapped in an envelope and
 * signed by a ground-station key. The signature covers the command, target,
 * issuing key, a fresh timestamp, and a unique nonce, so an attacker cannot
 * forge, alter, or replay it. The signed payload is canonical JSON of every
 * field except the signature, which is exactly what {@link #signedBytes()}
 * reproduces.
 */
public final class CommandEnvelope {

    public final String command;
    public final String target;
    public final String groundStationId;
    public final String keyId;
    public final double issuedAt;
    public final String nonce;
    public final Map<String, Object> params;
    public final String signatureHex;

    public CommandEnvelope(
            String command,
            String target,
            String groundStationId,
            String keyId,
            double issuedAt,
            String nonce,
            Map<String, Object> params,
            String signatureHex) {
        this.command = command;
        this.target = target;
        this.groundStationId = groundStationId;
        this.keyId = keyId;
        this.issuedAt = issuedAt;
        this.nonce = nonce;
        this.params = (params == null) ? new LinkedHashMap<>() : params;
        this.signatureHex = (signatureHex == null) ? "" : signatureHex;
    }

    /** The exact bytes that are signed and verified (canonical JSON, no signature). */
    public byte[] signedBytes() {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("command", command);
        payload.put("target", target);
        payload.put("ground_station_id", groundStationId);
        payload.put("key_id", keyId);
        payload.put("issued_at", issuedAt);
        payload.put("nonce", nonce);
        payload.put("params", params);
        return CanonicalJson.dumps(payload).getBytes(StandardCharsets.UTF_8);
    }

    public CommandEnvelope withSignature(String newSignatureHex) {
        return new CommandEnvelope(
                command, target, groundStationId, keyId, issuedAt, nonce, params, newSignatureHex);
    }

    @SuppressWarnings("unchecked")
    public static CommandEnvelope fromMap(Map<String, Object> d) {
        Object paramsObj = d.getOrDefault("params", new LinkedHashMap<>());
        Map<String, Object> params =
                (paramsObj == null) ? new LinkedHashMap<>() : (Map<String, Object>) paramsObj;
        return new CommandEnvelope(
                (String) d.get("command"),
                (String) d.get("target"),
                (String) d.get("ground_station_id"),
                (String) d.get("key_id"),
                toDouble(d.get("issued_at")),
                (String) d.get("nonce"),
                params,
                (String) d.getOrDefault("signature_hex", ""));
    }

    private static double toDouble(Object o) {
        return ((Number) o).doubleValue();
    }
}
