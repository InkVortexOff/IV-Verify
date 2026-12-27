package com.inkvortex.ivverify;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

final class AdaptiveDifficulty {

    private static final long WINDOW_MS = 30L * 60L * 1000L;

    private final Map<String, Deque<Long>> failures = new ConcurrentHashMap<>();

    int difficulty(String ip, int base, int maxExtra) {
        if (ip == null) {
            return base;
        }
        Deque<Long> times = failures.get(ip);
        if (times == null) {
            return base;
        }
        long now = System.currentTimeMillis();
        synchronized (times) {
            prune(times, now);
            int extra = Math.min(maxExtra, times.size() / 3);
            return base + extra;
        }
    }

    int failures(String ip) {
        if (ip == null) {
            return 0;
        }
        Deque<Long> times = failures.get(ip);
        if (times == null) {
            return 0;
        }
        long now = System.currentTimeMillis();
        synchronized (times) {
            prune(times, now);
            return times.size();
        }
    }

    void failed(String ip) {
        if (ip == null) {
            return;
        }
        long now = System.currentTimeMillis();
        Deque<Long> times = failures.computeIfAbsent(ip, key -> new ArrayDeque<>());
        synchronized (times) {
            prune(times, now);
            times.addLast(now);
            while (times.size() > 60) {
                times.pollFirst();
            }
        }
    }

    void succeeded(String ip) {
        if (ip != null) {
            failures.remove(ip);
        }
    }

    void cleanup() {
        long now = System.currentTimeMillis();
        failures.entrySet().removeIf(entry -> {
            Deque<Long> times = entry.getValue();
            synchronized (times) {
                prune(times, now);
                return times.isEmpty();
            }
        });
    }

    private static void prune(Deque<Long> times, long now) {
        while (!times.isEmpty() && now - times.peekFirst() > WINDOW_MS) {
            times.pollFirst();
        }
    }
}
