package com.inkvortex.ivverify;

import org.bukkit.entity.Player;

import java.net.InetSocketAddress;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

final class TokenService {

    private static final long MIN_PUZZLE_MILLIS = 700L;
    private static final int PUZZLE_TOLERANCE = 7;
    private static final int MAX_PUZZLE_ATTEMPTS = 10;

    enum Result {
        OK,
        CREATE_LIMITED,
        ALREADY,
        EXPIRED,
        BAD_POW,
        BAD_GESTURE,
        BAD_BEHAVIOR,
        BAD_PUZZLE,
        BAD_UNLOCK,
        BAD_FINGERPRINT,
        RATE_LIMITED,
        IP_MISMATCH,
        TOO_MANY
    }

    static final class Session {
        final String token;
        final UUID uuid;
        final String name;
        final String ip;
        final String challenge;
        final int difficulty;
        final long issuedAt;
        final long expiresAt;
        final PuzzleService.Puzzle puzzle;
        final AtomicInteger attempts = new AtomicInteger();
        final AtomicInteger puzzleAttempts = new AtomicInteger();
        final AtomicInteger powAttempts = new AtomicInteger();
        volatile long puzzleStartedAt;
        volatile boolean powUnlocked;
        volatile String fingerprint;
        volatile String browserNonce;
        volatile boolean solved;
        volatile String receipt;
        volatile long solvedAt;
        volatile long removeAt;
        volatile Integer lastSliderX;

        Integer puzzleVariant() {
            PuzzleService.Puzzle puzzle = this.puzzle;
            return puzzle == null ? null : puzzle.variant();
        }

        Session(String token, UUID uuid, String name, String ip, String challenge, int difficulty,
                long issuedAt, long expiresAt, PuzzleService.Puzzle puzzle) {
            this.token = token;
            this.uuid = uuid;
            this.name = name;
            this.ip = ip;
            this.challenge = challenge;
            this.difficulty = difficulty;
            this.issuedAt = issuedAt;
            this.expiresAt = expiresAt;
            this.puzzle = puzzle;
            this.removeAt = expiresAt;
        }
    }

    private final Map<String, Session> sessions = new ConcurrentHashMap<>();
    private final byte[] secret = Crypto.secret();
    private final Settings settings;
    private final FingerprintLimiter limiter;
    private final PuzzleService puzzles;
    private final AdaptiveDifficulty adaptive = new AdaptiveDifficulty();
    private final BehaviorAnalyzer behavior = new BehaviorAnalyzer();

    TokenService(Settings settings, PuzzleService puzzles) {
        this.settings = settings;
        this.puzzles = puzzles;
        this.limiter = new FingerprintLimiter(settings.maxSolvesPerFingerprint);
    }

    Session create(Player player) {
        long now = System.currentTimeMillis();
        InetSocketAddress address = player.getAddress();
        String ip = address == null || address.getAddress() == null
                ? null
                : address.getAddress().getHostAddress();
        Session session = new Session(
                Crypto.token(),
                player.getUniqueId(),
                player.getName(),
                ip,
                Crypto.challenge(),
                settings.adaptivePow
                        ? adaptive.difficulty(ip, settings.powDifficulty, settings.powMaxExtra)
                        : settings.powDifficulty,
                now,
                now + ttlSeconds(ip) * 1000L,
                puzzles.newPuzzle()
        );
        int playerActive = 0;
        int ipActive = 0;
        for (Session existing : sessions.values()) {
            if (existing.solved || now >= existing.expiresAt) {
                continue;
            }
            if (existing.uuid.equals(player.getUniqueId())) {
                playerActive++;
            }
            if (ip != null && ip.equals(existing.ip)) {
                ipActive++;
            }
        }
        if (playerActive >= settings.maxActiveSessionsPerPlayer
                || (ip != null && ipActive >= settings.maxActiveSessionsPerIp)) {
            return null;
        }
        sessions.put(session.token, session);
        return session;
    }

    boolean hasActive(UUID uuid) {
        long now = System.currentTimeMillis();
        return sessions.values().stream()
                .anyMatch(existing -> !existing.solved && now < existing.expiresAt
                        && existing.uuid.equals(uuid));
    }

    private int ttlSeconds(String ip) {
        int seconds = settings.timeoutSeconds;
        if (!settings.adaptiveTtl) {
            return seconds;
        }
        int failures = adaptive.failures(ip);
        double factor = failures >= 10 ? 0.30 : failures >= 6 ? 0.45 : failures >= 3 ? 0.65 : 1.0;
        return Math.max(settings.minTimeoutSeconds, (int) Math.round(seconds * factor));
    }

    Session find(String token) {
        if (token == null || token.isEmpty()) {
            return null;
        }
        return sessions.get(token);
    }

    record SessionInfo(String name, String ip, long issuedAt, long expiresAt,
                       int attempts, int puzzleAttempts, boolean unlocked, int difficulty) {
    }

    List<SessionInfo> activeSessions() {
        long now = System.currentTimeMillis();
        return sessions.values().stream()
                .filter(session -> !session.solved && now < session.expiresAt)
                .sorted(Comparator.comparingLong(session -> session.issuedAt))
                .map(session -> new SessionInfo(session.name, session.ip, session.issuedAt,
                        session.expiresAt, session.attempts.get(), session.puzzleAttempts.get(),
                        session.powUnlocked, session.difficulty))
                .toList();
    }

    boolean expired(Session session) {
        return session == null || System.currentTimeMillis() >= session.expiresAt;
    }

    Result unlock(Session session, long counter, String fingerprint, String remoteIp) {
        if (session == null) {
            return Result.EXPIRED;
        }
        if (session.solved) {
            return Result.ALREADY;
        }
        if (expired(session)) {
            return Result.EXPIRED;
        }
        if (session.powAttempts.incrementAndGet() > 80) {
            adaptive.failed(remoteIp);
            return Result.TOO_MANY;
        }
        if (settings.strictIp && session.ip != null && !Crypto.sameAddress(session.ip, remoteIp)) {
            return Result.IP_MISMATCH;
        }
        if (fingerprint == null || fingerprint.isBlank() || fingerprint.length() > 128) {
            return Result.BAD_FINGERPRINT;
        }
        synchronized (session) {
            if (session.fingerprint == null) {
                session.fingerprint = fingerprint;
            } else if (!session.fingerprint.equals(fingerprint)) {
                return Result.BAD_FINGERPRINT;
            }
        }
        if (!Crypto.verifyPow(session.challenge, counter, session.difficulty)) {
            adaptive.failed(remoteIp);
            return Result.BAD_POW;
        }
        session.powUnlocked = true;
        session.puzzleStartedAt = System.currentTimeMillis();
        return Result.OK;
    }

    Result solve(Session session, long counter, String fingerprint, String remoteIp, int sliderX,
                 String gesture) {
        if (session == null) {
            return Result.EXPIRED;
        }
        if (session.solved) {
            return Result.ALREADY;
        }
        if (expired(session)) {
            return Result.EXPIRED;
        }
        if (session.attempts.incrementAndGet() > 160) {
            adaptive.failed(remoteIp);
            return Result.TOO_MANY;
        }
        if (settings.strictIp && session.ip != null && !Crypto.sameAddress(session.ip, remoteIp)) {
            return Result.IP_MISMATCH;
        }
        if (!session.powUnlocked) {
            return Result.BAD_UNLOCK;
        }
        if (session.fingerprint != null
                && (fingerprint == null || !session.fingerprint.equals(fingerprint))) {
            return Result.BAD_FINGERPRINT;
        }
        if (!Crypto.verifyPow(session.challenge, counter, session.difficulty)) {
            adaptive.failed(remoteIp);
            return Result.BAD_POW;
        }
        if (session.puzzle == null || session.puzzleStartedAt == 0L
                || System.currentTimeMillis() - session.puzzleStartedAt < MIN_PUZZLE_MILLIS) {
            return Result.BAD_PUZZLE;
        }
        if (settings.requireGesture && session.puzzle != null) {
            boolean human;
            if (settings.behaviorEnabled) {
                int threshold = Math.min(6, settings.behaviorMinScore
                        + (adaptive.failures(remoteIp) >= 3 ? 1 : 0));
                BehaviorAnalyzer.Report report = behavior.assess(gesture, sliderX,
                        session.puzzle.maxX, threshold);
                if (report.verdict == BehaviorAnalyzer.Verdict.MALFORMED) {
                    adaptive.failed(remoteIp);
                    return Result.BAD_GESTURE;
                }
                boolean flatBot = report.score <= 1 && report.points >= 6 && report.distance >= 40;
                if (flatBot) {
                    adaptive.failed(remoteIp);
                    return Result.BAD_BEHAVIOR;
                }
                human = true;
            } else {
                human = gestureValid(gesture, sliderX, session.puzzle.maxX);
            }
            if (!human) {
                adaptive.failed(remoteIp);
                return Result.BAD_BEHAVIOR;
            }
        }
        if (session.puzzleAttempts.incrementAndGet() > MAX_PUZZLE_ATTEMPTS) {
            return Result.TOO_MANY;
        }
        if (sliderX < 0 || sliderX > session.puzzle.maxX
                || Math.abs(sliderX - session.puzzle.targetX) > PUZZLE_TOLERANCE) {
            adaptive.failed(remoteIp);
            return Result.BAD_PUZZLE;
        }
        session.lastSliderX = sliderX;
        String key = "ip:" + (remoteIp == null ? "unknown" : remoteIp) + "|u:" + session.uuid;
        if (!limiter.allow(key)) {
            adaptive.failed(remoteIp);
            return Result.RATE_LIMITED;
        }
        synchronized (session) {
            if (session.solved) {
                return Result.ALREADY;
            }
            session.solvedAt = System.currentTimeMillis();
            session.receipt = Crypto.hmacHex(secret,
                    session.token + "|" + session.uuid + "|" + session.solvedAt);
            session.removeAt = session.solvedAt;
            session.solved = true;
        }
        adaptive.succeeded(remoteIp);
        sessions.remove(session.token, session);
        return Result.OK;
    }

    private boolean gestureValid(String gesture, int sliderX, int maxX) {
        if (gesture == null || gesture.isBlank() || gesture.length() > 4096) {
            return false;
        }
        String[] parts = gesture.split(",");
        if (parts.length < 2 || parts.length > 120) {
            return false;
        }
        int firstTime = -1;
        int previousTime = -1;
        int previousX = -1;
        int lastX = -1;
        boolean moved = false;
        for (String part : parts) {
            int colon = part.indexOf(':');
            if (colon <= 0 || colon >= part.length() - 1) {
                return false;
            }
            int time;
            int x;
            try {
                time = Integer.parseInt(part.substring(0, colon));
                x = Integer.parseInt(part.substring(colon + 1));
            } catch (NumberFormatException exception) {
                return false;
            }
            if (time < 0 || time > 60000 || x < 0 || x > maxX) {
                return false;
            }
            if (previousTime >= 0 && time < previousTime) {
                return false;
            }
            if (previousX >= 0 && Math.abs(x - previousX) >= 2) {
                moved = true;
            }
            if (firstTime < 0) {
                firstTime = time;
            }
            previousTime = time;
            previousX = x;
            lastX = x;
        }
        return firstTime <= 50
                && previousTime >= settings.gestureMinMillis
                && moved
                && Math.abs(lastX - sliderX) <= 12;
    }

    boolean receiptValid(Session session) {
        if (session == null || !session.solved || session.receipt == null) {
            return false;
        }
        String expected = Crypto.hmacHex(secret,
                session.token + "|" + session.uuid + "|" + session.solvedAt);
        return Crypto.equals(expected, session.receipt);
    }

    void remove(Session session) {
        if (session != null) {
            sessions.remove(session.token, session);
        }
    }

    void cleanup() {
        long now = System.currentTimeMillis();
        sessions.entrySet().removeIf(entry -> now > entry.getValue().removeAt);
        limiter.cleanup();
        adaptive.cleanup();
    }
}
