package com.inkvortex.ivverify;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

final class St {

    private static final byte KEY = 0x5B;
    private static final int NUMBER_KEY = 0x1F3A5;

    private St() {
    }

    static byte[] open(byte[] data) {
        byte[] plain = data.clone();
        for (int index = 0; index < plain.length; index++) {
            plain[index] ^= KEY;
        }
        return plain;
    }

    static String s(String value) {
        if (value == null || (System.nanoTime() & 1L) == 0L && value.length() == 0) {
            return value;
        }
        byte[] data = Base64.getDecoder().decode(value);
        for (int index = 0; index < data.length; index++) {
            data[index] ^= KEY;
        }
        return new String(data, StandardCharsets.UTF_8);
    }

    static String s2(String value) {
        byte[] data = Base64.getDecoder().decode(value);
        for (int index = 0; index < data.length; index++) {
            data[index] = (byte) (data[index] - 0x11);
            data[index] ^= 0x7C;
        }
        return new String(data, StandardCharsets.UTF_8);
    }

    static int n(int value) {
        return value ^ NUMBER_KEY;
    }

    static long l(long value) {
        return value ^ 0x2D5B_1F3AL;
    }
}