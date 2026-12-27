package com.inkvortex.ivverify;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;
import java.util.logging.Logger;

final class AuditLog {

    private static final long MAX_BYTES = 4L * 1024L * 1024L;

    private final Logger logger;
    private final Path file;
    private final boolean enabled;
    private final int alertThreshold;
    private final long alertWindowMs;
    private final long alertCooldownMs;
    private final Consumer<String> alertSink;
    private final Map<String, Deque<Long>> recent = new ConcurrentHashMap<>();
    private final Map<String, Long> lastAlert = new ConcurrentHashMap<>();

    AuditLog(Logger logger, Path folder, Settings settings, Consumer<String> alertSink) {
        this.logger = logger;
        this.enabled = settings.auditEnabled;
        this.file = folder.resolve(settings.auditFile);
        this.alertThreshold = settings.auditAlertThreshold;
        this.alertWindowMs = settings.auditAlertWindowSeconds * 1000L;
        this.alertCooldownMs = settings.auditAlertCooldownSeconds * 1000L;
        this.alertSink = alertSink;
    }

    void failure(String ip, String player, String token, String reason, String challenge) {
        write("fail", ip, player, token, reason, challenge);
        if (alertThreshold <= 0 || ip == null) {
            return;
        }
        long now = System.currentTimeMillis();
        Deque<Long> times = recent.computeIfAbsent(ip, key -> new ArrayDeque<>());
        int count;
        synchronized (times) {
            while (!times.isEmpty() && now - times.peekFirst() > alertWindowMs) {
                times.pollFirst();
            }
            times.addLast(now);
            if (times.size() > 400) {
                times.pollFirst();
            }
            count = times.size();
        }
        if (count < alertThreshold) {
            return;
        }
        Long previous = lastAlert.get(ip);
        if (previous != null && now - previous < alertCooldownMs) {
            return;
        }
        if (previous == null ? lastAlert.putIfAbsent(ip, now) != null : !lastAlert.replace(ip, previous, now)) {
            return;
        }
        long minutes = Math.max(1L, alertWindowMs / 60000L);
        String message = "всплеск неудачных проверок с " + ip + ": " + count
                + " за " + minutes + " мин (последняя причина: " + reason + ")";
        logger.warning("IV-Verify: " + message);
        alertSink.accept(message);
    }

    void success(String ip, String player) {
        write("ok", ip, player, null, null, null);
        if (ip != null) {
            recent.remove(ip);
        }
    }

    void rejected(String ip, String player, String token, String reason) {
        write("block", ip, player, token, reason, null);
    }

    void cleanup() {
        long now = System.currentTimeMillis();
        recent.entrySet().removeIf(entry -> {
            Deque<Long> times = entry.getValue();
            synchronized (times) {
                while (!times.isEmpty() && now - times.peekFirst() > alertWindowMs) {
                    times.pollFirst();
                }
                return times.isEmpty();
            }
        });
        lastAlert.entrySet().removeIf(entry -> now - entry.getValue() > alertCooldownMs);
    }

    private synchronized void write(String kind, String ip, String player, String token,
                                    String reason, String challenge) {
        if (!enabled) {
            return;
        }
        StringBuilder line = new StringBuilder(160);
        line.append(Instant.now()).append(' ').append(kind)
                .append(" ip=").append(safe(ip))
                .append(" player=").append(safe(player))
                .append(" token=").append(shortToken(token));
        if (reason != null) {
            line.append(" reason=").append(safe(reason));
        }
        if (challenge != null) {
            line.append(" challenge=").append(safe(challenge));
        }
        line.append(System.lineSeparator());
        try {
            rotateIfNeeded();
            Files.createDirectories(file.getParent());
            Files.writeString(file, line, StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        } catch (IOException exception) {
            logger.warning("IV-Verify: не удалось записать аудит: " + exception.getMessage());
        }
    }

    private void rotateIfNeeded() throws IOException {
        if (!Files.exists(file) || Files.size(file) < MAX_BYTES) {
            return;
        }
        Files.move(file, file.resolveSibling(file.getFileName() + ".1"),
                java.nio.file.StandardCopyOption.REPLACE_EXISTING);
    }

    private static String safe(String value) {
        if (value == null || value.isEmpty()) {
            return "-";
        }
        StringBuilder clean = new StringBuilder(value.length());
        for (int index = 0; index < value.length() && clean.length() < 64; index++) {
            char character = value.charAt(index);
            clean.append(Character.isLetterOrDigit(character)
                    || character == '.' || character == ':' || character == '_' || character == '-'
                    || character == '/' ? character : '_');
        }
        return clean.toString();
    }

    private static String shortToken(String token) {
        if (token == null || token.isBlank()) {
            return "-";
        }
        return token.length() <= 8 ? token : token.substring(0, 8);
    }
}
