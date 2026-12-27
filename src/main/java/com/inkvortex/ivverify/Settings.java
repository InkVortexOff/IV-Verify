package com.inkvortex.ivverify;

import org.bukkit.configuration.file.FileConfiguration;

import java.util.List;
import java.util.Locale;

public final class Settings {

    final String bind;
    final int port;
    final boolean tlsEnabled;
    final int tlsPort;
    final String tlsKeystore;
    final String tlsPassword;
    final boolean tlsAutoGenerate;
    final String publicUrl;
    final boolean autoReload;
    final int timeoutSeconds;
    final boolean adaptiveTtl;
    final int minTimeoutSeconds;
    final int verifyIntervalSeconds;
    final boolean recheckOnline;
    final int powDifficulty;
    final boolean adaptivePow;
    final int powMaxExtra;
    final int maxSolvesPerFingerprint;
    final boolean strictIp;
    final boolean freezeMovement;
    final double freezeRadius;
    final List<String> allowedCommands;
    final boolean bindBrowser;
    final boolean requireGesture;
    final int gestureMinMillis;
    final boolean behaviorEnabled;
    final int behaviorMinScore;
    final boolean fingerprintStrict;
    final int httpRateLimit;
    final int apiRateLimit;
    final int puzzleRateLimit;
    final int sessionRateLimit;
    final int maxActiveSessionsPerPlayer;
    final int maxActiveSessionsPerIp;
    final List<String> trustedProxies;
    final int forwardedHops;
    final List<String> allowedHosts;
    final boolean groupsEnabled;
    public final String groupUnverified;
    public final String groupVerified;
    public final boolean groupCreate;
    public final String groupPrefix;
    public final int groupWeight;
    final boolean adminEnabled;
    final String adminUser;
    final String adminPassword;
    final List<String> adminIps;
    final boolean auditEnabled;
    final String auditFile;
    final int auditAlertThreshold;
    final int auditAlertWindowSeconds;
    final int auditAlertCooldownSeconds;

    Settings(FileConfiguration config) {
        this.bind = config.getString("server.bind", "0.0.0.0");
        this.port = clamp(config.getInt("server.port", 8080), 1, 65535);
        this.tlsEnabled = config.getBoolean("server.tls.enabled", false);
        this.tlsPort = clamp(config.getInt("server.tls.port", 8443), 1, 65535);
        String keystore = config.getString("server.tls.keystore", "keystore.p12");
        this.tlsKeystore = keystore == null || keystore.isBlank() ? "keystore.p12" : keystore.trim();
        String tlsSecret = config.getString("server.tls.password", "");
        this.tlsPassword = tlsSecret == null ? "" : tlsSecret;
        this.tlsAutoGenerate = config.getBoolean("server.tls.auto-generate", true);
        this.publicUrl = config.getString("server.public-url", "");
        this.autoReload = config.getBoolean("auto-reload", true);
        this.timeoutSeconds = clamp(config.getInt("verification.timeout-seconds", 300), 30, 1800);
        this.adaptiveTtl = config.getBoolean("verification.adaptive-ttl", true);
        this.minTimeoutSeconds = clamp(config.getInt("verification.min-timeout-seconds", 60), 30, 1800);
        this.verifyIntervalSeconds = clamp(config.getInt("verification.interval-seconds", 3600), 0, 604800);
        this.recheckOnline = config.getBoolean("verification.recheck-online", true);
        this.powDifficulty = clamp(config.getInt("verification.pow-difficulty", 14), 8, 28);
        this.adaptivePow = config.getBoolean("verification.adaptive-pow", true);
        this.powMaxExtra = clamp(config.getInt("verification.pow-max-extra", 3), 0, 8);
        this.maxSolvesPerFingerprint = config.getInt("verification.max-solves-per-fingerprint", 3);
        this.strictIp = config.getBoolean("verification.strict-ip", false);
        this.freezeMovement = config.getBoolean("verification.freeze-movement", true);
        this.freezeRadius = clamp(config.getDouble("verification.freeze-radius", 0.0), 0.0, 32.0);
        List<String> commands = config.getStringList("verification.allowed-commands");
        if (commands.isEmpty()) {
            commands = List.of("/verify", "/ivverify", "/login", "/register",
                    "/reg", "/log", "/piauth", "/auth");
        }
        this.allowedCommands = commands.stream()
                .map(command -> command.toLowerCase(Locale.ROOT).trim())
                .filter(command -> !command.isEmpty())
                .toList();
        this.bindBrowser = config.getBoolean("verification.bind-browser", true);
        this.requireGesture = config.getBoolean("verification.require-gesture", true);
        this.gestureMinMillis = clamp(config.getInt("verification.gesture-min-millis", 250), 100, 5000);
        this.behaviorEnabled = config.getBoolean("verification.behavior.enabled", true);
        this.behaviorMinScore = clamp(config.getInt("verification.behavior.min-score", 3), 0, 6);
        this.fingerprintStrict = config.getBoolean("verification.fingerprint-strict", true);
        this.httpRateLimit = clamp(config.getInt("server.http-rate-limit", 300), 0, 10000);
        this.apiRateLimit = clamp(config.getInt("server.api-rate-limit", 30), 0, 10000);
        this.puzzleRateLimit = clamp(config.getInt("server.puzzle-rate-limit", 120), 0, 10000);
        this.sessionRateLimit = clamp(config.getInt("server.session-rate-limit", 20), 0, 10000);
        this.maxActiveSessionsPerPlayer = clamp(
                config.getInt("verification.max-active-sessions-per-player", 3), 1, 100);
        this.maxActiveSessionsPerIp = clamp(
                config.getInt("verification.max-active-sessions-per-ip", 30), 1, 10000);
        this.trustedProxies = config.getStringList("server.trusted-proxies").stream()
                .map(String::trim)
                .filter(value -> !value.isEmpty())
                .toList();
        this.forwardedHops = clamp(config.getInt("server.forwarded-hops", 1), 0, 10);
        List<String> hosts = config.getStringList("server.allowed-hosts").stream()
                .map(value -> value.trim().toLowerCase(Locale.ROOT))
                .filter(value -> !value.isEmpty())
                .toList();
        this.allowedHosts = hosts;
        this.groupsEnabled = config.getBoolean("groups.enabled", true);
        String unverifiedGroup = config.getString("groups.unverified", "unverified");
        this.groupUnverified = unverifiedGroup == null || unverifiedGroup.isBlank()
                ? "unverified" : unverifiedGroup.trim();
        String verifiedGroup = config.getString("groups.verified", "");
        this.groupVerified = verifiedGroup == null ? "" : verifiedGroup.trim();
        this.groupCreate = config.getBoolean("groups.create-group", true);
        String prefixValue = config.getString("groups.prefix", "&7&lUNVERIFIED");
        this.groupPrefix = prefixValue == null ? "" : prefixValue;
        this.groupWeight = clamp(config.getInt("groups.weight", 9999), 0, 100000);
        this.adminEnabled = config.getBoolean("admin.enabled", true);
        String adminName = config.getString("admin.username", "admin");
        this.adminUser = adminName == null || adminName.isBlank() ? "admin" : adminName.trim();
        String adminSecret = config.getString("admin.password", "");
        this.adminPassword = adminSecret == null ? "" : adminSecret;
        this.adminIps = config.getStringList("admin.allow-ips").stream()
                .map(String::trim)
                .filter(value -> !value.isEmpty())
                .toList();
        this.auditEnabled = config.getBoolean("audit.enabled", true);
        String auditName = config.getString("audit.file", "audit.log");
        this.auditFile = auditName == null || auditName.isBlank() ? "audit.log" : auditName.trim();
        this.auditAlertThreshold = clamp(config.getInt("audit.alert-threshold", 12), 0, 1000);
        this.auditAlertWindowSeconds = clamp(config.getInt("audit.alert-window-seconds", 300), 30, 86400);
        this.auditAlertCooldownSeconds = clamp(config.getInt("audit.alert-cooldown-seconds", 900), 0, 86400);
    }

    String publicHost() {
        try {
            java.net.URI uri = java.net.URI.create(baseUrl());
            String host = uri.getHost();
            if (host != null && !host.isBlank()) {
                return host;
            }
        } catch (IllegalArgumentException ignored) {
        }
        return "localhost";
    }

    String baseUrl() {
        String configured = publicUrl == null ? "" : publicUrl.trim();
        if (!configured.isEmpty()) {
            while (configured.endsWith("/")) {
                configured = configured.substring(0, configured.length() - 1);
            }
            return configured;
        }
        String host = bind == null || bind.isBlank() ? "127.0.0.1" : bind;
        if (host.equals("0.0.0.0") || host.equals("::")) {
            host = "127.0.0.1";
        }
        return "http://" + host + (port == 80 ? "" : ":" + port);
    }

    String link(String token) {
        return baseUrl() + "/v/" + token;
    }

    private static int clamp(int value, int min, int max) {
        return Math.max(min, Math.min(max, value));
    }

    private static double clamp(double value, double min, double max) {
        return Math.max(min, Math.min(max, value));
    }
}
