// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.jspecify.annotations.Nullable;

/**
 * A small JSON reader and writer for the test fixtures, the same on the JVM and on Android (which has no JSON parser
 * in Java SE, and whose org.json is not on the JVM). Objects are {@code LinkedHashMap}s, arrays {@code ArrayList}s,
 * numbers {@code Long}s (the fixtures hold integers only), and strings, booleans and null as themselves.
 */
final class TestJson {
    private final String text;
    private int position;

    private TestJson(String text) {
        this.text = text;
    }

    static @Nullable Object parse(String text) {
        TestJson parser = new TestJson(text);
        Object value = parser.readValue();
        parser.skipWhitespace();
        if (parser.position != text.length()) {
            throw parser.error("trailing characters");
        }
        return value;
    }

    @SuppressWarnings("unchecked")
    static Map<String, @Nullable Object> asObject(@Nullable Object value) {
        return (Map<String, @Nullable Object>) requireType(value, Map.class);
    }

    @SuppressWarnings("unchecked")
    static List<@Nullable Object> asArray(@Nullable Object value) {
        return (List<@Nullable Object>) requireType(value, List.class);
    }

    private static Object requireType(@Nullable Object value, Class<?> type) {
        if (!type.isInstance(value)) {
            throw new IllegalArgumentException("expected a JSON " + type.getSimpleName() + ", got " + value);
        }
        return value;
    }

    /** JSON text of a string, with the escapes of Python's json.dumps(ensure_ascii=False). */
    static String quote(String value) {
        StringBuilder builder = new StringBuilder("\"");
        for (int index = 0; index < value.length(); index++) {
            char character = value.charAt(index);
            switch (character) {
                case '"':
                    builder.append("\\\"");
                    break;
                case '\\':
                    builder.append("\\\\");
                    break;
                case '\n':
                    builder.append("\\n");
                    break;
                case '\r':
                    builder.append("\\r");
                    break;
                case '\t':
                    builder.append("\\t");
                    break;
                default:
                    if (character < 0x20) {
                        builder.append(String.format("\\u%04x", (int) character));
                    } else {
                        builder.append(character);
                    }
            }
        }
        return builder.append('"').toString();
    }

    private @Nullable Object readValue() {
        skipWhitespace();
        if (position >= text.length()) {
            throw error("unexpected end");
        }
        char character = text.charAt(position);
        switch (character) {
            case '{':
                return readObject();
            case '[':
                return readArray();
            case '"':
                return readString();
            case 't':
                expect("true");
                return Boolean.TRUE;
            case 'f':
                expect("false");
                return Boolean.FALSE;
            case 'n':
                expect("null");
                return null;
            default:
                return readNumber();
        }
    }

    private Map<String, @Nullable Object> readObject() {
        Map<String, @Nullable Object> object = new LinkedHashMap<>();
        position++;
        skipWhitespace();
        if (peek() == '}') {
            position++;
            return object;
        }
        while (true) {
            skipWhitespace();
            String key = readString();
            skipWhitespace();
            expect(":");
            object.put(key, readValue());
            skipWhitespace();
            char separator = text.charAt(position++);
            if (separator == '}') {
                return object;
            }
            if (separator != ',') {
                throw error("expected , or }");
            }
        }
    }

    private List<@Nullable Object> readArray() {
        List<@Nullable Object> array = new ArrayList<>();
        position++;
        skipWhitespace();
        if (peek() == ']') {
            position++;
            return array;
        }
        while (true) {
            array.add(readValue());
            skipWhitespace();
            char separator = text.charAt(position++);
            if (separator == ']') {
                return array;
            }
            if (separator != ',') {
                throw error("expected , or ]");
            }
        }
    }

    private String readString() {
        if (peek() != '"') {
            throw error("expected a string");
        }
        position++;
        StringBuilder builder = new StringBuilder();
        while (true) {
            char character = text.charAt(position++);
            if (character == '"') {
                return builder.toString();
            }
            if (character != '\\') {
                builder.append(character);
                continue;
            }
            char escape = text.charAt(position++);
            switch (escape) {
                case 'n':
                    builder.append('\n');
                    break;
                case 't':
                    builder.append('\t');
                    break;
                case 'r':
                    builder.append('\r');
                    break;
                case 'b':
                    builder.append('\b');
                    break;
                case 'f':
                    builder.append('\f');
                    break;
                case 'u':
                    builder.append((char) Integer.parseInt(text.substring(position, position + 4), 16));
                    position += 4;
                    break;
                default:
                    builder.append(escape);
            }
        }
    }

    private Long readNumber() {
        int start = position;
        if (peek() == '-') {
            position++;
        }
        while (position < text.length() && Character.isDigit(text.charAt(position))) {
            position++;
        }
        if (start == position || (position < text.length() && ".eE".indexOf(text.charAt(position)) >= 0)) {
            throw error("expected an integer");
        }
        return Long.parseLong(text.substring(start, position));
    }

    private void expect(String token) {
        if (!text.startsWith(token, position)) {
            throw error("expected " + token);
        }
        position += token.length();
    }

    private char peek() {
        return position < text.length() ? text.charAt(position) : '\0';
    }

    private void skipWhitespace() {
        while (position < text.length() && Character.isWhitespace(text.charAt(position))) {
            position++;
        }
    }

    private IllegalArgumentException error(String message) {
        return new IllegalArgumentException("JSON: " + message + " at " + position);
    }
}
