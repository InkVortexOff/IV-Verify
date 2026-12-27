package com.inkvortex.ivverify;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

final class HttpRateLimiter {

    private static final long WINDOW_MS = 60_000L;

    private final int max;
    private final Map<String, Window> windows = new ConcurrentHashMap<>();

    HttpRateLimiter(int max) {
        this.max = max;
    }

    boolean allow(String ip) {
        if (max <= 0 || ip == null) {
            return true;
        }
        long now = System.currentTimeMillis();
        if (windows.size() > 4096) {
            cleanup(now);
        }
        Window window = windows.computeIfAbsent(ip, key -> new Window(now));
        synchronized (window) {
            if (now - window.start >= WINDOW_MS) {
                window.start = now;
                window.count = 0;
            }
            if (window.count >= max) {
                return false;
            }
            window.count++;
            return true;
        }
    }

    private void cleanup(long now) {
        windows.entrySet().removeIf(entry -> now - entry.getValue().start > WINDOW_MS * 2);
    }

    private static final class Window {
        long start;
        int count;

        Window(long start) {
            this.start = start;
        }
    }
}
