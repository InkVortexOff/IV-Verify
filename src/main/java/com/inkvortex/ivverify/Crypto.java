package com.inkvortex.ivverify;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;

final class Crypto {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final HexFormat HEX = HexFormat.of();

    private Crypto() {
    }

    static String token() {
        byte[] bytes = new byte[24];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    static String challenge() {
        byte[] bytes = new byte[16];
        RANDOM.nextBytes(bytes);
        return HEX.formatHex(bytes);
    }

    static byte[] secret() {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        return bytes;
    }

    static String hex(byte[] bytes) {
        return HEX.formatHex(bytes);
    }

    static byte[] sha256(String input) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(input.getBytes(StandardCharsets.UTF_8));
        } catch (Exception exception) {
            throw new IllegalStateException(exception);
        }
    }

    static int leadingZeroBits(byte[] hash) {
        int bits = 0;
        for (byte value : hash) {
            if (value == 0) {
                bits += 8;
                continue;
            }
            bits += Integer.numberOfLeadingZeros(value & 0xFF) - 24;
            break;
        }
        return bits;
    }

    static boolean verifyPow(String challenge, long counter, int difficulty) {
        if (counter < 0 || challenge == null || challenge.isEmpty()) {
            return false;
        }
        return leadingZeroBits(sha256(challenge + ":" + counter)) >= difficulty;
    }

    static String hmacHex(byte[] key, String data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return HEX.formatHex(mac.doFinal(data.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception exception) {
            throw new IllegalStateException(exception);
        }
    }

    static boolean equals(String first, String second) {
        if (first == null || second == null) {
            return false;
        }
        return MessageDigest.isEqual(first.getBytes(StandardCharsets.UTF_8), second.getBytes(StandardCharsets.UTF_8));
    }

    static boolean sameAddress(String first, String second) {
        if (first == null || second == null) {
            return false;
        }
        return normalizeAddress(first).equals(normalizeAddress(second));
    }

    private static String normalizeAddress(String address) {
        String normalized = address.trim();
        if (normalized.startsWith("::ffff:")) {
            normalized = normalized.substring(7);
        }
        int zone = normalized.indexOf('%');
        if (zone > 0) {
            normalized = normalized.substring(0, zone);
        }
        return normalized;
    }
}
