package com.inkvortex.ivverify;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

final class FingerprintLimiter {

    private static final long WINDOW_MS = 60L * 60L * 1000L;

    private final Map<String, Deque<Long>> solves = new ConcurrentHashMap<>();
    private final int max;

    FingerprintLimiter(int max) {
        this.max = max;
    }

    boolean allow(String fingerprint) {
        if (max <= 0 || fingerprint == null || fingerprint.isBlank()) {
            return true;
        }
        long now = System.currentTimeMillis();
        Deque<Long> times = solves.computeIfAbsent(fingerprint, key -> new ArrayDeque<>());
        synchronized (times) {
            while (!times.isEmpty() && now - times.peekFirst() > WINDOW_MS) {
                times.pollFirst();
            }
            if (times.size() >= max) {
                return false;
            }
            times.addLast(now);
            return true;
        }
    }

    void cleanup() {
        long now = System.currentTimeMillis();
        solves.entrySet().removeIf(entry -> {
            Deque<Long> times = entry.getValue();
            synchronized (times) {
                while (!times.isEmpty() && now - times.peekFirst() > WINDOW_MS) {
                    times.pollFirst();
                }
                return times.isEmpty();
            }
        });
    }
}
