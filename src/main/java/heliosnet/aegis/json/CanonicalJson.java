package heliosnet.aegis.json;

import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Canonical JSON serializer matching CPython's {@code json.dumps(obj, sort_keys=True)}
 * byte-for-byte for the value space used by the command-authentication core.
 *
 * <p>The original Python core computes the bytes that are signed and verified by
 * calling {@code json.dumps(..., sort_keys=True).encode("utf-8")}. For signatures
 * to match across languages, the Java port must reproduce that exact encoding:
 *
 * <ul>
 *   <li>object keys sorted lexicographically (by UTF-16 code unit, which equals
 *       Python's ordering for the ASCII keys used here);
 *   <li>{@code ", "} between items and {@code ": "} after a key (Python's default
 *       separators when {@code indent} is not set);
 *   <li>Python's default {@code ensure_ascii=True} string escaping;
 *   <li>integral doubles rendered with a trailing {@code .0} (Python renders the
 *       envelope timestamp {@code 1000.0}, never {@code 1000}).
 * </ul>
 *
 * <p>Supported value types mirror what envelopes and certificates carry:
 * {@link String}, {@link Boolean}, {@link Long}/{@link Integer}, {@link Double},
 * {@link Map} (string keys), {@link List}, and {@code null}.
 */
public final class CanonicalJson {

    private CanonicalJson() {}

    public static String dumps(Object value) {
        StringBuilder sb = new StringBuilder();
        write(sb, value);
        return sb.toString();
    }

    private static void write(StringBuilder sb, Object value) {
        if (value == null) {
            sb.append("null");
        } else if (value instanceof String) {
            writeString(sb, (String) value);
        } else if (value instanceof Boolean) {
            sb.append(((Boolean) value) ? "true" : "false");
        } else if (value instanceof Double || value instanceof Float) {
            writeDouble(sb, ((Number) value).doubleValue());
        } else if (value instanceof Number) {
            sb.append(value.toString()); // Long / Integer / BigInteger: integral
        } else if (value instanceof Map) {
            writeMap(sb, (Map<?, ?>) value);
        } else if (value instanceof List) {
            writeList(sb, (List<?>) value);
        } else {
            throw new IllegalArgumentException(
                    "unsupported JSON value type: " + value.getClass());
        }
    }

    private static void writeMap(StringBuilder sb, Map<?, ?> map) {
        // sort_keys=True: lexicographic by key string.
        TreeMap<String, Object> sorted = new TreeMap<>();
        for (Map.Entry<?, ?> e : map.entrySet()) {
            sorted.put(String.valueOf(e.getKey()), e.getValue());
        }
        sb.append('{');
        boolean first = true;
        for (Map.Entry<String, Object> e : sorted.entrySet()) {
            if (!first) {
                sb.append(", ");
            }
            first = false;
            writeString(sb, e.getKey());
            sb.append(": ");
            write(sb, e.getValue());
        }
        sb.append('}');
    }

    private static void writeList(StringBuilder sb, List<?> list) {
        sb.append('[');
        boolean first = true;
        for (Object o : list) {
            if (!first) {
                sb.append(", ");
            }
            first = false;
            write(sb, o);
        }
        sb.append(']');
    }

    /** Matches Python repr of a float for the integral / simple cases used here. */
    private static void writeDouble(StringBuilder sb, double d) {
        if (d == Math.rint(d) && !Double.isInfinite(d)) {
            // Python prints integral floats as "1000.0".
            long asLong = (long) d;
            sb.append(asLong).append(".0");
        } else {
            // Python uses repr() (shortest round-trip). Java's Double.toString is
            // also a shortest round-trip representation; adequate for fixtures here.
            sb.append(Double.toString(d));
        }
    }

    /** Reproduces json.dumps default ensure_ascii=True escaping. */
    private static void writeString(StringBuilder sb, String s) {
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"':
                    sb.append("\\\"");
                    break;
                case '\\':
                    sb.append("\\\\");
                    break;
                case '\n':
                    sb.append("\\n");
                    break;
                case '\r':
                    sb.append("\\r");
                    break;
                case '\t':
                    sb.append("\\t");
                    break;
                case '\b':
                    sb.append("\\b");
                    break;
                case '\f':
                    sb.append("\\f");
                    break;
                default:
                    if (c < 0x20 || c > 0x7e) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        sb.append('"');
    }
}
