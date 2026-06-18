package heliosnet.aegis.json;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Minimal, dependency-free JSON parser used only to read the committed fixtures.
 *
 * <p>It parses into Java values that round-trip through {@link CanonicalJson}:
 * objects become {@link LinkedHashMap}, arrays become {@link ArrayList}, integral
 * numbers become {@link Long}, fractional numbers become {@link Double}, plus
 * {@link String}, {@link Boolean}, and {@code null}. Object insertion order is
 * preserved so that re-serialization is faithful where it matters.
 */
public final class JsonParser {

    private final String src;
    private int pos;

    private JsonParser(String src) {
        this.src = src;
    }

    public static Object parse(String src) {
        JsonParser p = new JsonParser(src);
        p.skipWs();
        Object v = p.parseValue();
        p.skipWs();
        if (p.pos != src.length()) {
            throw new IllegalArgumentException("trailing content at " + p.pos);
        }
        return v;
    }

    private Object parseValue() {
        char c = peek();
        switch (c) {
            case '{':
                return parseObject();
            case '[':
                return parseArray();
            case '"':
                return parseString();
            case 't':
            case 'f':
                return parseBoolean();
            case 'n':
                expect("null");
                return null;
            default:
                return parseNumber();
        }
    }

    private Map<String, Object> parseObject() {
        Map<String, Object> map = new LinkedHashMap<>();
        expectChar('{');
        skipWs();
        if (peek() == '}') {
            pos++;
            return map;
        }
        while (true) {
            skipWs();
            String key = parseString();
            skipWs();
            expectChar(':');
            skipWs();
            map.put(key, parseValue());
            skipWs();
            char c = next();
            if (c == '}') {
                break;
            }
            if (c != ',') {
                throw err("expected , or }");
            }
        }
        return map;
    }

    private List<Object> parseArray() {
        List<Object> list = new ArrayList<>();
        expectChar('[');
        skipWs();
        if (peek() == ']') {
            pos++;
            return list;
        }
        while (true) {
            skipWs();
            list.add(parseValue());
            skipWs();
            char c = next();
            if (c == ']') {
                break;
            }
            if (c != ',') {
                throw err("expected , or ]");
            }
        }
        return list;
    }

    private String parseString() {
        expectChar('"');
        StringBuilder sb = new StringBuilder();
        while (true) {
            char c = next();
            if (c == '"') {
                break;
            }
            if (c == '\\') {
                char e = next();
                switch (e) {
                    case '"': sb.append('"'); break;
                    case '\\': sb.append('\\'); break;
                    case '/': sb.append('/'); break;
                    case 'n': sb.append('\n'); break;
                    case 'r': sb.append('\r'); break;
                    case 't': sb.append('\t'); break;
                    case 'b': sb.append('\b'); break;
                    case 'f': sb.append('\f'); break;
                    case 'u':
                        String hex = src.substring(pos, pos + 4);
                        pos += 4;
                        sb.append((char) Integer.parseInt(hex, 16));
                        break;
                    default:
                        throw err("bad escape \\" + e);
                }
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    private Boolean parseBoolean() {
        if (peek() == 't') {
            expect("true");
            return Boolean.TRUE;
        }
        expect("false");
        return Boolean.FALSE;
    }

    private Object parseNumber() {
        int start = pos;
        boolean fractional = false;
        while (pos < src.length()) {
            char c = src.charAt(pos);
            if (c == '-' || c == '+' || (c >= '0' && c <= '9')) {
                pos++;
            } else if (c == '.' || c == 'e' || c == 'E') {
                fractional = true;
                pos++;
            } else {
                break;
            }
        }
        String num = src.substring(start, pos);
        if (fractional) {
            return Double.parseDouble(num);
        }
        return Long.parseLong(num);
    }

    private void skipWs() {
        while (pos < src.length() && Character.isWhitespace(src.charAt(pos))) {
            pos++;
        }
    }

    private char peek() {
        return src.charAt(pos);
    }

    private char next() {
        return src.charAt(pos++);
    }

    private void expectChar(char c) {
        if (next() != c) {
            throw err("expected '" + c + "'");
        }
    }

    private void expect(String word) {
        if (!src.startsWith(word, pos)) {
            throw err("expected '" + word + "'");
        }
        pos += word.length();
    }

    private IllegalArgumentException err(String msg) {
        return new IllegalArgumentException("JSON parse error at " + pos + ": " + msg);
    }
}
