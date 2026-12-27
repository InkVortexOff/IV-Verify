package com.inkvortex.ivverify;

import org.eclipse.jetty.http.HttpFields;
import org.eclipse.jetty.http.HttpHeader;
import org.eclipse.jetty.alpn.server.ALPNServerConnectionFactory;
import org.eclipse.jetty.http2.server.HTTP2ServerConnectionFactory;
import org.eclipse.jetty.io.Content;
import org.eclipse.jetty.server.Handler;
import org.eclipse.jetty.server.HttpConfiguration;
import org.eclipse.jetty.server.HttpConnectionFactory;
import org.eclipse.jetty.server.Request;
import org.eclipse.jetty.server.Response;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.server.SslConnectionFactory;
import org.eclipse.jetty.util.BufferUtil;
import org.eclipse.jetty.util.Callback;
import org.eclipse.jetty.util.ssl.SslContextFactory;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

final class WebServer {

    private static final Pattern STRING_FIELD = Pattern.compile("\"([a-zA-Z]+)\"\\s*:\\s*\"([^\"]*)\"");
    private static final Pattern NUMBER_FIELD = Pattern.compile("\"([a-zA-Z]+)\"\\s*:\\s*(\\d{1,19})");
    private static final String BROWSER_COOKIE = "ivv_browser";
    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("HH:mm:ss");

    private final IVVerifyPlugin plugin;
    private final Settings settings;
    private final TokenService tokens;
    private final AuditLog audit;
    private final Stats stats;
    private final Analytics analytics;
    private final Consumer<TokenService.Session> onVerified;
    private final HttpRateLimiter rateLimiter;
    private final HttpRateLimiter apiLimiter;
    private final HttpRateLimiter puzzleLimiter;
    private final HttpRateLimiter sessionLimiter;

    private final String appHtml;
    private final String landingHtml;
    private final String appCss;
    private final String appJs;
    private final String powJs;
    private final String favicon;
    private final byte[] fontUnboundedCyr;
    private final byte[] fontUnboundedLat;
    private final byte[] fontManropeCyr;
    private final byte[] fontManropeLat;

    private Server jetty;

    WebServer(IVVerifyPlugin plugin, Settings settings, TokenService tokens, AuditLog audit,
              Stats stats, Analytics analytics, Consumer<TokenService.Session> onVerified) {
        this.plugin = plugin;
        this.settings = settings;
        this.tokens = tokens;
        this.audit = audit;
        this.stats = stats;
        this.analytics = analytics;
        this.onVerified = onVerified;
        this.rateLimiter = new HttpRateLimiter(settings.httpRateLimit);
        this.apiLimiter = new HttpRateLimiter(settings.apiRateLimit);
        this.puzzleLimiter = new HttpRateLimiter(settings.puzzleRateLimit);
        this.sessionLimiter = new HttpRateLimiter(settings.sessionRateLimit);
        this.appHtml = resource("web/app.html");
        this.landingHtml = resource("web/landing.html");
        this.appCss = resource("web/app.css");
        this.appJs = resource("web/app.js");
        this.powJs = resource("web/pow.js");
        this.favicon = resource("web/favicon.svg");
        this.fontUnboundedCyr = resourceBytes("web/fonts/unbounded-cyrillic.woff2");
        this.fontUnboundedLat = resourceBytes("web/fonts/unbounded-latin.woff2");
        this.fontManropeCyr = resourceBytes("web/fonts/manrope-cyrillic.woff2");
        this.fontManropeLat = resourceBytes("web/fonts/manrope-latin.woff2");
    }

    void start() throws Exception {
        HttpConfiguration http = new HttpConfiguration();
        http.setSendServerVersion(false);
        http.setSendXPoweredBy(false);
        http.setSendDateHeader(false);
        http.setRequestHeaderSize(16 * 1024);

        Server server = new Server();
        ServerConnector secure = null;
        ServerConnector plain = new ServerConnector(server, new HttpConnectionFactory(http));
        plain.setHost(settings.bind);
        plain.setPort(settings.port);
        plain.setIdleTimeout(30_000);
        server.addConnector(plain);

        if (settings.tlsEnabled) {
            File keystore = new File(plugin.getDataFolder(), settings.tlsKeystore);
            if (!keystore.isFile() && settings.tlsAutoGenerate) {
                KeystoreFactory.ensure(keystore, settings.tlsPassword, settings.publicHost(),
                        plugin.getLogger());
            }
            if (!keystore.isFile()) {
                plugin.getLogger().warning("IV-Verify: TLS включён, но " + keystore
                        + " не найден — HTTPS не поднят.");
            } else {
                try {
                    SslContextFactory.Server ssl = new SslContextFactory.Server();
                    ssl.setKeyStorePath(keystore.getAbsolutePath());
                    ssl.setKeyStorePassword(settings.tlsPassword);
                    ssl.setKeyStoreType("PKCS12");
                    HttpConnectionFactory http11 = new HttpConnectionFactory(http);
                    HTTP2ServerConnectionFactory h2 = new HTTP2ServerConnectionFactory(http);
                    ALPNServerConnectionFactory alpn;
                    ClassLoader previousLoader = Thread.currentThread().getContextClassLoader();
                    try {
                        Thread.currentThread().setContextClassLoader(
                                ALPNServerConnectionFactory.class.getClassLoader());
                        alpn = new ALPNServerConnectionFactory();
                    } finally {
                        Thread.currentThread().setContextClassLoader(previousLoader);
                    }
                    alpn.setDefaultProtocol(http11.getProtocol());
                    secure = new ServerConnector(server,
                            new SslConnectionFactory(ssl, alpn.getProtocol()),
                            alpn, h2, http11);
                    secure.setHost(settings.bind);
                    secure.setPort(settings.tlsPort);
                    secure.setIdleTimeout(30_000);
                    server.addConnector(secure);
                } catch (Exception exception) {
                    plugin.getLogger().warning("IV-Verify: HTTPS не поднят ("
                            + exception.getMessage() + ") — продолжаю только по HTTP.");
                }
            }
        }

        server.setHandler(new RootHandler());
        try {
            server.start();
        } catch (Exception exception) {
            if (secure == null) {
                throw exception;
            }
            server.removeConnector(secure);
            plugin.getLogger().warning("IV-Verify: HTTPS не запустился ("
                    + exception.getMessage() + ") — работаю только по HTTP.");
            server.start();
        }
        this.jetty = server;
        plugin.getLogger().info("IV-Verify слушает " + settings.bind + ":" + settings.port
                + (settings.tlsEnabled ? " (+HTTPS " + settings.tlsPort + ")" : "")
                + " (публичный адрес: " + settings.baseUrl() + ")");
    }

    void stop() {
        if (jetty != null) {
            try {
                jetty.stop();
            } catch (Exception exception) {
                plugin.getLogger().warning("IV-Verify: ошибка остановки Jetty: " + exception.getMessage());
            }
            jetty = null;
        }
    }

    private final class RootHandler extends Handler.Abstract {
        @Override
        public boolean handle(Request request, Response response, Callback callback) {
            dispatch(request, response, callback);
            return true;
        }
    }

    private void dispatch(Request request, Response response, Callback callback) {
        Ctx ctx = new Ctx(request, response, callback, settings.trustedProxies, settings.forwardedHops);
        try {
            route(ctx);
        } catch (Exception exception) {
            plugin.getLogger().warning("IV-Verify HTTP: " + exception);
            sendText(ctx, 500, "text/plain; charset=utf-8", "internal error");
        }
        if (!ctx.responded) {
            sendText(ctx, 404, "text/plain; charset=utf-8", "not found");
        }
    }

    private void route(Ctx ctx) throws IOException {
        String path = ctx.path;
        boolean readMethod = "GET".equalsIgnoreCase(ctx.method) || "HEAD".equalsIgnoreCase(ctx.method);
        if (!readMethod && !path.equals("/api/verify") && !path.equals("/api/unlock")) {
            sendText(ctx, 405, "text/plain; charset=utf-8", "method not allowed");
            return;
        }
        if (!path.equals("/health") && !rateLimiter.allow(ctx.remoteIp())) {
            sendText(ctx, 429, "text/plain; charset=utf-8", "too many requests");
            return;
        }
        if ((path.equals("/api/verify") || path.equals("/api/unlock"))
                && !apiLimiter.allow(ctx.remoteIp())) {
            sendText(ctx, 429, "text/plain; charset=utf-8", "too many requests");
            return;
        }
        if (path.startsWith("/puzzle/") && !puzzleLimiter.allow(ctx.remoteIp())) {
            sendText(ctx, 429, "text/plain; charset=utf-8", "too many requests");
            return;
        }
        if (path.startsWith("/v/") && !sessionLimiter.allow(ctx.remoteIp())) {
            sendText(ctx, 429, "text/plain; charset=utf-8", "too many requests");
            return;
        }
        if (path.equals("/health")) {
            sendText(ctx, 200, "text/plain; charset=utf-8", "ok");
            return;
        }
        if (path.equals("/api/unlock")) {
            handleUnlock(ctx);
            return;
        }
        if (path.equals("/api/verify")) {
            handleVerify(ctx);
            return;
        }
        if (path.startsWith("/puzzle/bg/")) {
            servePuzzle(ctx, path.substring("/puzzle/bg/".length()), true);
            return;
        }
        if (path.startsWith("/puzzle/piece/")) {
            servePuzzle(ctx, path.substring("/puzzle/piece/".length()), false);
            return;
        }
        if (path.equals("/admin")) {
            serveAdmin(ctx);
            return;
        }
        if (path.equals("/admin/stats.json") || path.equals("/admin/export.csv")
                || path.equals("/admin/export.json")) {
            serveAdminExport(ctx);
            return;
        }
        if (path.startsWith("/assets/")) {
            serveAsset(ctx, path.substring("/assets/".length()));
            return;
        }
        if (path.startsWith("/v/")) {
            serveApp(ctx, path.substring("/v/".length()));
            return;
        }
        if (path.equals("/") || path.equals("/index.html")) {
            serveLanding(ctx);
            return;
        }
        serveApp(ctx, "");
    }

    private void serveLanding(Ctx ctx) {
        send(ctx, 200, "text/html; charset=utf-8",
                landingHtml.getBytes(StandardCharsets.UTF_8), "no-store");
    }

    private void serveApp(Ctx ctx, String token) {
        TokenService.Session session = tokens.find(token);
        String state;
        int status = 200;
        if (session == null) {
            state = "missing";
            status = 404;
        } else if (session.solved) {
            state = "done";
        } else if (tokens.expired(session)) {
            state = "expired";
            status = 410;
        } else if (settings.bindBrowser) {
            String cookie = ctx.cookie(BROWSER_COOKIE);
            if (session.browserNonce == null) {
                session.browserNonce = Crypto.token();
                setBrowserCookie(ctx, session.browserNonce, session.expiresAt);
                state = "pending";
            } else if (Crypto.equals(session.browserNonce, cookie)) {
                state = "pending";
            } else {
                state = "locked";
                status = 409;
                audit.rejected(ctx.remoteIp(), session.name, token, "browser-locked");
            }
        } else {
            state = "pending";
        }
        PuzzleService.Puzzle puzzle = session == null ? null : session.puzzle;
        String html = appHtml
                .replace("{{STATE}}", state)
                .replace("{{PLAYER}}", escapeHtml(session == null ? "" : session.name))
                .replace("{{TOKEN}}", escapeHtml(session == null ? "" : session.token))
                .replace("{{CHALLENGE}}", escapeHtml(session == null ? "" : session.challenge))
                .replace("{{DIFFICULTY}}", Integer.toString(session == null ? 0 : session.difficulty))
                .replace("{{EXPIRES}}", Long.toString(session == null ? 0 : session.expiresAt))
                .replace("{{SESSION}}", escapeHtml(session == null ? "" : shortId(session.token)))
                .replace("{{PUZZLE_W}}", Integer.toString(puzzle == null ? 0 : puzzle.width))
                .replace("{{PUZZLE_H}}", Integer.toString(puzzle == null ? 0 : puzzle.height))
                .replace("{{PIECE_W}}", Integer.toString(puzzle == null ? 0 : puzzle.pieceWidth))
                .replace("{{PIECE_H}}", Integer.toString(puzzle == null ? 0 : puzzle.pieceHeight))
                .replace("{{PIECE_Y}}", Integer.toString(puzzle == null ? 0 : puzzle.targetY))
                .replace("{{PUZZLE_MAX}}", Integer.toString(puzzle == null ? 0 : puzzle.maxX))
                .replace("{{BIND}}", settings.bindBrowser ? "on" : "off");
        send(ctx, status, "text/html; charset=utf-8", html.getBytes(StandardCharsets.UTF_8), "no-store");
    }

    private void servePuzzle(Ctx ctx, String token, boolean background) {
        TokenService.Session session = tokens.find(token);
        if (session == null || session.solved || tokens.expired(session) || session.puzzle == null
                || !session.powUnlocked) {
            sendText(ctx, 404, "text/plain; charset=utf-8", "not found");
            return;
        }
        if (settings.bindBrowser && !Crypto.equals(session.browserNonce, ctx.cookie(BROWSER_COOKIE))) {
            sendText(ctx, 404, "text/plain; charset=utf-8", "not found");
            return;
        }
        if (session.puzzleStartedAt == 0L) {
            session.puzzleStartedAt = System.currentTimeMillis();
        }
        if (background) {
            analytics.recordPuzzleShown("variant:" + session.puzzle.variant());
        }
        byte[] image = background ? session.puzzle.background() : session.puzzle.piece();
        send(ctx, 200, background ? "image/jpeg" : "image/png", image, "no-store");
    }

    private void serveAsset(Ctx ctx, String name) {
        switch (name) {
            case "app.css" -> send(ctx, 200, "text/css; charset=utf-8",
                    appCss.getBytes(StandardCharsets.UTF_8), "no-cache");
            case "app.js" -> send(ctx, 200, "application/javascript; charset=utf-8",
                    appJs.getBytes(StandardCharsets.UTF_8), "no-cache");
            case "pow.js" -> send(ctx, 200, "application/javascript; charset=utf-8",
                    powJs.getBytes(StandardCharsets.UTF_8), "no-cache");
            case "favicon.svg" -> send(ctx, 200, "image/svg+xml",
                    favicon.getBytes(StandardCharsets.UTF_8), "public, max-age=86400");
            case "fonts/unbounded-cyrillic.woff2" -> send(ctx, 200, "font/woff2",
                    fontUnboundedCyr, "public, max-age=31536000, immutable");
            case "fonts/unbounded-latin.woff2" -> send(ctx, 200, "font/woff2",
                    fontUnboundedLat, "public, max-age=31536000, immutable");
            case "fonts/manrope-cyrillic.woff2" -> send(ctx, 200, "font/woff2",
                    fontManropeCyr, "public, max-age=31536000, immutable");
            case "fonts/manrope-latin.woff2" -> send(ctx, 200, "font/woff2",
                    fontManropeLat, "public, max-age=31536000, immutable");
            default -> sendText(ctx, 404, "text/plain; charset=utf-8", "not found");
        }
    }

    private void handleUnlock(Ctx ctx) throws IOException {
        if (!"POST".equalsIgnoreCase(ctx.method)) {
            sendJson(ctx, 405, "{\"ok\":false,\"error\":\"method\"}");
            return;
        }
        String contentType = ctx.header("Content-Type");
        if (contentType == null || !contentType.toLowerCase(Locale.ROOT).startsWith("application/json")) {
            sendJson(ctx, 415, "{\"ok\":false,\"error\":\"type\"}");
            return;
        }
        String origin = ctx.header("Origin");
        if (origin != null && !sameOrigin(ctx, origin)) {
            sendJson(ctx, 403, "{\"ok\":false,\"error\":\"origin\"}");
            return;
        }
        byte[] raw;
        try {
            raw = ctx.body(8192);
        } catch (IOException exception) {
            sendJson(ctx, 413, "{\"ok\":false,\"error\":\"body\"}");
            return;
        }
        String body = new String(raw, StandardCharsets.UTF_8);
        String token = stringField(body, "token");
        String fp = stringField(body, "fp");
        Long counter = longField(body, "counter");
        Long webdriver = longField(body, "wd");
        String remoteIp = ctx.remoteIp();
        if (token == null || fp == null || counter == null) {
            sendJson(ctx, 400, "{\"ok\":false,\"error\":\"bad\"}");
            return;
        }
        if (settings.fingerprintStrict
                && (isHeadless(ctx.header("User-Agent")) || (webdriver != null && webdriver > 0))) {
            audit.rejected(remoteIp, null, token, "headless");
            sendJson(ctx, 403, "{\"ok\":false,\"error\":\"browser\"}");
            return;
        }
        TokenService.Session session = tokens.find(token);
        if (session == null) {
            audit.rejected(remoteIp, null, token, "unknown-token");
            sendJson(ctx, 404, "{\"ok\":false,\"error\":\"missing\"}");
            return;
        }
        if (settings.bindBrowser && !Crypto.equals(session.browserNonce, ctx.cookie(BROWSER_COOKIE))) {
            audit.rejected(remoteIp, session.name, token, "browser");
            sendJson(ctx, 403, "{\"ok\":false,\"error\":\"browser\"}");
            return;
        }
        TokenService.Result result = tokens.unlock(session, counter, fp, remoteIp);
        switch (result) {
            case OK, ALREADY -> sendJson(ctx, 200, "{\"ok\":true}");
            case EXPIRED -> sendJson(ctx, 410, "{\"ok\":false,\"error\":\"expired\"}");
            case BAD_POW -> sendJson(ctx, 400, "{\"ok\":false,\"error\":\"pow\"}");
            case BAD_FINGERPRINT -> sendJson(ctx, 403, "{\"ok\":false,\"error\":\"fingerprint\"}");
            case IP_MISMATCH -> sendJson(ctx, 403, "{\"ok\":false,\"error\":\"ip\"}");
            case TOO_MANY -> sendJson(ctx, 429, "{\"ok\":false,\"error\":\"attempts\"}");
            default -> sendJson(ctx, 400, "{\"ok\":false,\"error\":\"unlock\"}");
        }
    }

    private static boolean isHeadless(String userAgent) {
        if (userAgent == null || userAgent.isBlank()) {
            return true;
        }
        String lower = userAgent.toLowerCase(Locale.ROOT);
        return lower.contains("headless") || lower.contains("phantomjs")
                || lower.contains("selenium") || lower.contains("puppeteer")
                || lower.contains("playwright");
    }

    private void handleVerify(Ctx ctx) throws IOException {
        if (!"POST".equalsIgnoreCase(ctx.method)) {
            sendJson(ctx, 405, "{\"ok\":false,\"error\":\"method\"}");
            return;
        }
        String contentType = ctx.header("Content-Type");
        if (contentType == null || !contentType.toLowerCase(Locale.ROOT).startsWith("application/json")) {
            sendJson(ctx, 415, "{\"ok\":false,\"error\":\"type\"}");
            return;
        }
        String origin = ctx.header("Origin");
        if (origin != null && !sameOrigin(ctx, origin)) {
            sendJson(ctx, 403, "{\"ok\":false,\"error\":\"origin\"}");
            return;
        }
        byte[] raw;
        try {
            raw = ctx.body(8192);
        } catch (IOException exception) {
            sendJson(ctx, 413, "{\"ok\":false,\"error\":\"body\"}");
            return;
        }
        String body = new String(raw, StandardCharsets.UTF_8);
        String token = stringField(body, "token");
        String fingerprint = stringField(body, "fp");
        String gesture = stringField(body, "gesture");
        Long counter = longField(body, "counter");
        Long slider = longField(body, "x");
        if (token == null || counter == null || slider == null) {
            sendJson(ctx, 400, "{\"ok\":false,\"error\":\"bad\"}");
            return;
        }
        if (slider < 0 || slider > 10_000L) {
            sendJson(ctx, 400, "{\"ok\":false,\"error\":\"puzzle\"}");
            return;
        }
        TokenService.Session session = tokens.find(token);
        if (session == null) {
            audit.rejected(ctx.remoteIp(), null, token, "unknown-token");
            sendJson(ctx, 404, "{\"ok\":false,\"error\":\"missing\"}");
            return;
        }
        if (settings.bindBrowser && !Crypto.equals(session.browserNonce, ctx.cookie(BROWSER_COOKIE))) {
            audit.rejected(ctx.remoteIp(), session.name, token, "browser");
            sendJson(ctx, 403, "{\"ok\":false,\"error\":\"browser\"}");
            return;
        }
        String remoteIp = ctx.remoteIp();
        TokenService.Result result = tokens.solve(session, counter, fingerprint, remoteIp,
                slider.intValue(), gesture);
        if (result == TokenService.Result.OK || result == TokenService.Result.ALREADY) {
            audit.success(remoteIp, session.name);
            stats.pass(result == TokenService.Result.OK
                    ? Math.max(0, session.solvedAt - session.issuedAt)
                    : 0);
        } else {
            audit.failure(remoteIp, session.name, token, reason(result), session.challenge);
            stats.fail(remoteIp);
            analytics.failed(new Analytics.Event(System.currentTimeMillis(), remoteIp,
                    session.name, Analytics.Stage.FAILED, reason(result),
                    session.puzzleVariant(), session.attempts.get(), session.lastSliderX, false),
                    reason(result));
        }
        switch (result) {
            case OK -> {
                if (!tokens.receiptValid(session)) {
                    sendJson(ctx, 500, "{\"ok\":false,\"error\":\"receipt\"}");
                    return;
                }
                plugin.getServer().getScheduler().runTask(plugin, () -> onVerified.accept(session));
                sendJson(ctx, 200, "{\"ok\":true,\"x\":" + session.puzzle.targetX + "}");
            }
            case ALREADY -> sendJson(ctx, 200, "{\"ok\":true,\"x\":"
                    + (session.puzzle == null ? 0 : session.puzzle.targetX) + "}");
            case EXPIRED -> sendJson(ctx, 410, "{\"ok\":false,\"error\":\"expired\"}");
            case BAD_GESTURE -> sendJson(ctx, 400, "{\"ok\":false,\"error\":\"gesture\"}");
            case BAD_BEHAVIOR -> sendJson(ctx, 400, "{\"ok\":false,\"error\":\"behavior\"}");
            case BAD_PUZZLE -> sendJson(ctx, 400, "{\"ok\":false,\"error\":\"puzzle\"}");
            case BAD_UNLOCK -> sendJson(ctx, 403, "{\"ok\":false,\"error\":\"unlock\"}");
            case BAD_FINGERPRINT -> sendJson(ctx, 403, "{\"ok\":false,\"error\":\"fingerprint\"}");
            case RATE_LIMITED -> sendJson(ctx, 429, "{\"ok\":false,\"error\":\"rate\"}");
            case IP_MISMATCH -> sendJson(ctx, 403, "{\"ok\":false,\"error\":\"ip\"}");
            case TOO_MANY -> sendJson(ctx, 429, "{\"ok\":false,\"error\":\"attempts\"}");
            default -> sendJson(ctx, 400, "{\"ok\":false,\"error\":\"pow\"}");
        }
    }

    private static String reason(TokenService.Result result) {
        return switch (result) {
            case EXPIRED -> "expired";
            case BAD_GESTURE -> "gesture";
            case BAD_BEHAVIOR -> "behavior";
            case BAD_PUZZLE -> "puzzle";
            case BAD_UNLOCK -> "unlock";
            case BAD_FINGERPRINT -> "fingerprint";
            case RATE_LIMITED -> "rate";
            case IP_MISMATCH -> "ip";
            case TOO_MANY -> "attempts";
            default -> "pow";
        };
    }

    private void serveAdmin(Ctx ctx) {
        if (!settings.adminEnabled || settings.adminPassword.isBlank()) {
            sendText(ctx, 404, "text/plain; charset=utf-8", "not found");
            return;
        }
        String ip = ctx.remoteIp();
        if (bruteLocked(ip)) {
            sendText(ctx, 429, "text/plain; charset=utf-8", "too many attempts");
            return;
        }
        if (!settings.adminIps.isEmpty() && (ip == null || !settings.adminIps.contains(ip))) {
            sendText(ctx, 403, "text/plain; charset=utf-8", "forbidden");
            return;
        }
        if (!authorized(ctx)) {
            recordBrute(ip);
            ctx.response.getHeaders().put("WWW-Authenticate", "Basic realm=\"IV-Verify admin\"");
            sendText(ctx, 401, "text/plain; charset=utf-8", "authorization required");
            return;
        }
        clearBrute(ip);
        Stats.Snapshot snapshot = stats.snapshot();
        List<TokenService.SessionInfo> sessions = tokens.activeSessions();
        send(ctx, 200, "text/html; charset=utf-8",
                adminPage(snapshot, sessions).getBytes(StandardCharsets.UTF_8), "no-store", ADMIN_CSP);
    }

    private static final int BRUTE_MAX_FAILS = 5;
    private static final long BRUTE_LOCK_MS = 15L * 60L * 1000L;
    private static final Map<String, BruteState> bruteByIp = new ConcurrentHashMap<>();

    private static final class BruteState {
        int fails;
        long lockedUntil;
    }

    private boolean bruteLocked(String ip) {
        if (ip == null) {
            return false;
        }
        BruteState state = bruteByIp.get(ip);
        if (state == null) {
            return false;
        }
        long now = System.currentTimeMillis();
        if (state.lockedUntil > now) {
            return true;
        }
        if (state.lockedUntil != 0L && state.lockedUntil <= now) {
            bruteByIp.remove(ip);
        }
        return false;
    }

    private void recordBrute(String ip) {
        if (ip == null) {
            return;
        }
        BruteState state = bruteByIp.computeIfAbsent(ip, key -> new BruteState());
        synchronized (state) {
            if (state.lockedUntil > System.currentTimeMillis()) {
                return;
            }
            state.fails++;
            if (state.fails >= BRUTE_MAX_FAILS) {
                state.lockedUntil = System.currentTimeMillis() + BRUTE_LOCK_MS;
                state.fails = 0;
                plugin.getLogger().warning("IV-Verify: админка заблокирована для " + ip
                        + " на 15 минут (подбор пароля)");
            }
        }
    }

    private void clearBrute(String ip) {
        if (ip != null) {
            bruteByIp.remove(ip);
        }
    }

    private void serveAdminExport(Ctx ctx) {
        if (!settings.adminEnabled || settings.adminPassword.isBlank()) {
            sendText(ctx, 404, "text/plain; charset=utf-8", "not found");
            return;
        }
        String ip = ctx.remoteIp();
        if (bruteLocked(ip)) {
            sendText(ctx, 429, "text/plain; charset=utf-8", "too many attempts");
            return;
        }
        if (!settings.adminIps.isEmpty() && (ip == null || !settings.adminIps.contains(ip))) {
            sendText(ctx, 403, "text/plain; charset=utf-8", "forbidden");
            return;
        }
        if (!authorized(ctx)) {
            recordBrute(ip);
            ctx.response.getHeaders().put("WWW-Authenticate", "Basic realm=\"IV-Verify admin\"");
            sendText(ctx, 401, "text/plain; charset=utf-8", "authorization required");
            return;
        }
        clearBrute(ip);
        if (ctx.path.endsWith(".json")) {
            String json = adminJson();
            send(ctx, 200, "application/json; charset=utf-8",
                    json.getBytes(StandardCharsets.UTF_8), "no-store", ADMIN_CSP);
        } else {
            String csv = adminCsv();
            send(ctx, 200, "text/csv; charset=utf-8",
                    csv.getBytes(StandardCharsets.UTF_8), "no-store", ADMIN_CSP);
        }
    }

    private String adminJson() {
        Stats.Snapshot snapshot = stats.snapshot();
        StringBuilder json = new StringBuilder(4096);
        json.append("{\"generated\":").append(System.currentTimeMillis())
                .append(",\"passed\":").append(snapshot.passed())
                .append(",\"failed\":").append(snapshot.failed())
                .append(",\"success_rate\":").append(cssNumber(snapshot.successRate()))
                .append(",\"average_millis\":").append(snapshot.averageMillis());
        json.append(",\"funnel\":{");
        List<Analytics.Count> funnel = analytics.funnel();
        boolean first = true;
        for (Analytics.Count count : funnel) {
            if (!first) {
                json.append(',');
            }
            first = false;
            json.append('"').append(count.key).append("\":").append(count.count);
        }
        json.append("},\"variants\":[");
        first = true;
        for (Analytics.Count count : analytics.variantStats()) {
            if (!first) {
                json.append(',');
            }
            first = false;
            json.append("{\"key\":\"").append(escapeJson(count.key))
                    .append("\",\"count\":").append(count.count).append('}');
        }
        json.append("],\"reasons\":[");
        first = true;
        for (Analytics.Count count : analytics.reasonStats()) {
            if (!first) {
                json.append(',');
            }
            first = false;
            json.append("{\"key\":\"").append(escapeJson(count.key))
                    .append("\",\"count\":").append(count.count).append('}');
        }
        json.append("],\"top_ip_failures\":[");
        first = true;
        for (Stats.Entry entry : snapshot.topIps()) {
            if (!first) {
                json.append(',');
            }
            first = false;
            json.append("{\"ip\":\"").append(escapeJson(entry.ip()))
                    .append("\",\"failures\":").append(entry.failures()).append('}');
        }
        json.append("]}");
        return json.toString();
    }

    private String adminCsv() {
        StringBuilder csv = new StringBuilder(8192);
        csv.append("ключ,значение\r\n");
        Stats.Snapshot snapshot = stats.snapshot();
        csv.append("passed,").append(snapshot.passed()).append("\r\n");
        csv.append("failed,").append(snapshot.failed()).append("\r\n");
        csv.append("success_rate,").append(snapshot.successRate()).append("\r\n");
        csv.append("average_millis,").append(snapshot.averageMillis()).append("\r\n");
        for (Analytics.Count count : analytics.funnel()) {
            csv.append("funnel.").append(count.key).append(',').append(count.count).append("\r\n");
        }
        for (Analytics.Count count : analytics.variantStats()) {
            csv.append("variant.").append(csvValue(count.key)).append(',').append(count.count).append("\r\n");
        }
        for (Analytics.Count count : analytics.reasonStats()) {
            csv.append("reason.").append(csvValue(count.key)).append(',').append(count.count).append("\r\n");
        }
        for (Stats.Entry entry : snapshot.topIps()) {
            csv.append("ip.").append(csvValue(entry.ip())).append(',').append(entry.failures()).append("\r\n");
        }
        return csv.toString();
    }

    private static String csvValue(String value) {
        if (value == null || value.isEmpty()) {
            return "";
        }
        return value.replace("\\", "\\\\").replace(",", "\\,").replace("\"", "\\\"");
    }

    private static String escapeJson(String value) {
        if (value == null || value.isEmpty()) {
            return "";
        }
        return value.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    private boolean authorized(Ctx ctx) {
        String header = ctx.header("Authorization");
        if (header == null || !header.regionMatches(true, 0, "Basic ", 0, 6)) {
            return false;
        }
        try {
            String decoded = new String(Base64.getDecoder().decode(header.substring(6).trim()),
                    StandardCharsets.UTF_8);
            int colon = decoded.indexOf(':');
            if (colon < 0) {
                return false;
            }
            boolean user = Crypto.equals(decoded.substring(0, colon), settings.adminUser);
            boolean pass = Crypto.equals(decoded.substring(colon + 1), settings.adminPassword);
            return user & pass;
        } catch (IllegalArgumentException exception) {
            return false;
        }
    }

    private static final String ADMIN_CSP = "default-src 'none'; img-src 'self' data:; "
            + "style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; "
            + "form-action 'none'; frame-ancestors 'none'";

    private static final DateTimeFormatter STAMP =
            DateTimeFormatter.ofPattern("dd.MM.yyyy · HH:mm", Locale.ROOT);

    private static final String ADMIN_CSS = """
            :root {
                color-scheme: dark;
                --paper: #05080f;
                --panel: #0a111d;
                --ink: #edf2f9;
                --muted: #9aa8bc;
                --line: rgba(255, 255, 255, 0.12);
                --line-soft: rgba(255, 255, 255, 0.06);
                --signal: #e9a06b;
                --ok: #9fd3a8;
                --bad: #ff6b6b;
                --warn: #e8c07a;
                --mono: ui-monospace, "SF Mono", "JetBrains Mono", Menlo, Consolas, monospace;
                --sans: "Inter", "Segoe UI", system-ui, -apple-system, sans-serif;
            }
            *, *::before, *::after { box-sizing: border-box; }
            html { -webkit-text-size-adjust: 100%; }
            body {
                margin: 0;
                min-height: 100vh;
                padding: 44px clamp(16px, 4vw, 56px) 60px;
                color: var(--ink);
                font: 14px/1.55 var(--sans);
                background:
                    radial-gradient(900px 460px at 6% -12%, rgba(233, 160, 107, 0.12), transparent 62%),
                    radial-gradient(760px 420px at 102% -4%, rgba(143, 195, 214, 0.06), transparent 58%),
                    var(--paper);
                -webkit-font-smoothing: antialiased;
                animation: page-in 0.6s ease both;
            }
            body::before {
                content: "";
                position: fixed;
                inset: -25%;
                z-index: 0;
                pointer-events: none;
                background-image:
                    linear-gradient(to right, rgba(242, 237, 227, 0.04) 1px, transparent 1px),
                    linear-gradient(to bottom, rgba(242, 237, 227, 0.04) 1px, transparent 1px);
                background-size: 54px 54px;
                -webkit-mask-image: radial-gradient(ellipse at 50% 0%, #000 25%, transparent 72%);
                mask-image: radial-gradient(ellipse at 50% 0%, #000 25%, transparent 72%);
                animation: grid-drift 36s linear infinite alternate;
            }
            main { position: relative; z-index: 1; max-width: 1160px; margin: 0 auto; }

            .top {
                display: flex;
                align-items: flex-end;
                justify-content: space-between;
                gap: 20px;
                flex-wrap: wrap;
                padding-bottom: 20px;
                margin-bottom: 26px;
                border-bottom: 1px solid var(--line);
                animation: rise 0.6s cubic-bezier(0.22, 0.68, 0.22, 1) both;
            }
            .brand { display: flex; align-items: baseline; gap: 16px; flex-wrap: wrap; }
            .brand h1 {
                margin: 0;
                font: 600 19px/1 var(--mono);
                letter-spacing: 0.28em;
                text-transform: uppercase;
            }
            .brand h1 em { color: var(--signal); font-style: normal; }
            .brand p {
                margin: 0;
                color: var(--muted);
                font: 11px/1 var(--mono);
                letter-spacing: 0.12em;
                text-transform: uppercase;
            }
            .meta {
                display: flex;
                align-items: center;
                gap: 12px;
                color: var(--muted);
                font: 11px/1 var(--mono);
                letter-spacing: 0.06em;
            }
            .stamp { font-variant-numeric: tabular-nums; }
            .live {
                display: inline-flex;
                align-items: center;
                gap: 8px;
                padding: 7px 12px;
                border: 1px solid var(--line);
                border-radius: 999px;
                background: rgba(242, 237, 227, 0.02);
            }
            .dot {
                width: 7px;
                height: 7px;
                border-radius: 50%;
                background: var(--ok);
                box-shadow: 0 0 0 0 rgba(184, 212, 138, 0.55);
                animation: pulse 2.4s ease-out infinite;
            }

            .stats {
                display: grid;
                grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
                gap: 12px;
                margin-bottom: 22px;
            }
            .card {
                position: relative;
                display: flex;
                flex-direction: column;
                gap: 9px;
                padding: 16px 18px 17px;
                background: linear-gradient(180deg, rgba(242, 237, 227, 0.035), rgba(242, 237, 227, 0.012));
                border: 1px solid var(--line);
                border-radius: 12px;
                overflow: hidden;
                opacity: 0;
                animation: rise 0.55s cubic-bezier(0.22, 0.68, 0.22, 1) forwards;
                transition: border-color 0.25s ease, background 0.25s ease;
            }
            .card:hover { border-color: rgba(242, 237, 227, 0.26); }
            .card::after {
                content: "";
                position: absolute;
                inset: 0;
                pointer-events: none;
                background: radial-gradient(140px 70px at 0% 0%, rgba(255, 90, 54, 0.12), transparent 70%);
                opacity: 0;
                transition: opacity 0.3s ease;
            }
            .card:hover::after { opacity: 1; }
            .card .k {
                color: var(--muted);
                font: 10px/1 var(--mono);
                letter-spacing: 0.16em;
                text-transform: uppercase;
            }
            .card .v {
                font: 600 29px/1 var(--mono);
                letter-spacing: -0.02em;
                font-variant-numeric: tabular-nums;
            }
            .card .c { color: var(--muted); font: 11px/1.2 var(--mono); }
            .card.pass { box-shadow: inset 2px 0 0 rgba(184, 212, 138, 0.55); }
            .card.fail { box-shadow: inset 2px 0 0 rgba(255, 122, 92, 0.55); }
            .card.pass .v { color: var(--ok); }
            .card.fail .v { color: var(--bad); }
            .card:nth-child(1) { animation-delay: 0.04s; }
            .card:nth-child(2) { animation-delay: 0.1s; }
            .card:nth-child(3) { animation-delay: 0.16s; }
            .card:nth-child(4) { animation-delay: 0.22s; }

            .rate {
                display: grid;
                grid-template-columns: auto 1fr;
                align-items: center;
                gap: clamp(20px, 4vw, 40px);
                padding: 22px 24px;
                margin-bottom: 26px;
                border: 1px solid var(--line);
                border-radius: 14px;
                background: linear-gradient(120deg, rgba(242, 237, 227, 0.035), rgba(13, 14, 18, 0.4));
                animation: rise 0.6s 0.24s cubic-bezier(0.22, 0.68, 0.22, 1) both;
            }
            .ring { position: relative; width: 118px; height: 118px; flex: none; }
            .ring svg { display: block; width: 100%; height: 100%; transform: rotate(-90deg); }
            .ring circle { fill: none; stroke-width: 8; }
            .ring .track { stroke: rgba(242, 237, 227, 0.09); }
            .ring-bar {
                stroke: var(--signal);
                stroke-linecap: round;
                transition: stroke-dashoffset 1.2s cubic-bezier(0.2, 0.7, 0.2, 1);
            }
            .ring-num {
                position: absolute;
                inset: 0;
                display: grid;
                place-items: center;
                font: 600 21px/1 var(--mono);
                font-variant-numeric: tabular-nums;
            }
            .rate-txt h2 {
                margin: 0 0 10px;
                color: var(--muted);
                font: 10px/1 var(--mono);
                letter-spacing: 0.18em;
                text-transform: uppercase;
            }
            .rate-txt .line {
                display: flex;
                align-items: baseline;
                gap: 18px;
                flex-wrap: wrap;
                margin-bottom: 12px;
            }
            .rate-txt .big {
                font: 600 34px/1 var(--mono);
                font-variant-numeric: tabular-nums;
            }
            .legend {
                display: inline-flex;
                gap: 16px;
                flex-wrap: wrap;
                color: var(--muted);
                font: 11px/1 var(--mono);
            }
            .legend span { display: inline-flex; align-items: center; gap: 7px; }
            .lg { width: 8px; height: 8px; border-radius: 2px; display: inline-block; }
            .lg.ok { background: var(--ok); }
            .lg.bad { background: var(--bad); }
            .meter {
                height: 7px;
                border-radius: 99px;
                background: rgba(242, 237, 227, 0.08);
                overflow: hidden;
            }
            .meter i {
                display: block;
                width: 0;
                height: 100%;
                border-radius: inherit;
                background: linear-gradient(90deg, var(--signal), #ff8d63);
                transition: width 1.2s cubic-bezier(0.2, 0.7, 0.2, 1);
            }
            .hint { margin: 10px 0 0; color: var(--muted); font: 11px/1.5 var(--mono); }

            .panel {
                margin-bottom: 20px;
                border: 1px solid var(--line);
                border-radius: 14px;
                background: rgba(12, 13, 17, 0.7);
                overflow: hidden;
                animation: rise 0.6s cubic-bezier(0.22, 0.68, 0.22, 1) both;
            }
            .panel:nth-of-type(4) { animation-delay: 0.3s; }
            .panel:nth-of-type(5) { animation-delay: 0.36s; }
            .panel-head {
                display: flex;
                align-items: baseline;
                justify-content: space-between;
                gap: 14px;
                padding: 14px 20px;
                border-bottom: 1px solid var(--line-soft);
            }
            .panel-head h2 {
                margin: 0;
                color: var(--ink);
                font: 600 11px/1 var(--mono);
                letter-spacing: 0.18em;
                text-transform: uppercase;
            }
            .panel-head span { color: var(--muted); font: 11px/1 var(--mono); }

            .scroll { overflow-x: auto; }
            table { width: 100%; border-collapse: collapse; font: 13px/1.4 var(--mono); }
            .scroll table { min-width: 560px; }
            th {
                padding: 10px 20px;
                text-align: left;
                color: var(--muted);
                font-size: 10px;
                font-weight: 500;
                letter-spacing: 0.16em;
                text-transform: uppercase;
                border-bottom: 1px solid var(--line-soft);
                white-space: nowrap;
            }
            td {
                padding: 11px 20px;
                border-bottom: 1px solid var(--line-soft);
                font-variant-numeric: tabular-nums;
                white-space: nowrap;
            }
            tbody tr {
                opacity: 0;
                animation: row-in 0.45s ease forwards;
                transition: background 0.2s ease;
            }
            tbody tr:hover { background: rgba(242, 237, 227, 0.03); }
            tbody tr:nth-child(1) { animation-delay: 0.34s; }
            tbody tr:nth-child(2) { animation-delay: 0.39s; }
            tbody tr:nth-child(3) { animation-delay: 0.44s; }
            tbody tr:nth-child(4) { animation-delay: 0.49s; }
            tbody tr:nth-child(5) { animation-delay: 0.54s; }
            tbody tr:nth-child(n + 6) { animation-delay: 0.58s; }
            tbody tr:last-child td { border-bottom: 0; }
            .right { text-align: right; }
            .num { font-variant-numeric: tabular-nums; }
            .ip { color: #c9ccd3; }
            .name { color: var(--ink); }
            .dim { color: var(--muted); }
            .empty { padding: 22px 20px; color: var(--muted); font: 12px/1 var(--mono); }

            .bar {
                width: 100%;
                max-width: 220px;
                height: 6px;
                border-radius: 99px;
                background: rgba(242, 237, 227, 0.08);
                overflow: hidden;
            }
            .bar i {
                display: block;
                width: 0;
                height: 100%;
                border-radius: inherit;
                background: var(--bad);
                opacity: 0.85;
                transition: width 0.9s 0.15s cubic-bezier(0.2, 0.7, 0.2, 1);
            }
            .clock {
                display: inline-block;
                min-width: 52px;
                color: var(--ink);
                font-variant-numeric: tabular-nums;
            }
            .clock.urgent { color: var(--warn); animation: blink 1.6s steps(2, end) infinite; }
            .cell-end { display: flex; align-items: center; justify-content: flex-end; gap: 9px; }
            .pill {
                display: inline-flex;
                align-items: center;
                gap: 6px;
                padding: 3px 9px;
                border-radius: 999px;
                border: 1px solid;
                font-size: 10px;
                letter-spacing: 0.08em;
                text-transform: uppercase;
            }
            .pill::before {
                content: "";
                width: 5px;
                height: 5px;
                border-radius: 50%;
                background: currentColor;
            }
            .pill.ok { color: var(--ok); border-color: rgba(184, 212, 138, 0.35); background: rgba(184, 212, 138, 0.08); }
            .pill.bad { color: var(--bad); border-color: rgba(255, 122, 92, 0.35); background: rgba(255, 122, 92, 0.08); }

            .funnel { padding: 10px 18px 16px; display: grid; gap: 10px; }
            .frow { display: grid; grid-template-columns: 130px 1fr 64px; align-items: center; gap: 12px; }
            .flabel { color: var(--muted); font: 12px/1 var(--mono); }
            .fnum { color: var(--ink); font: 13px/1 var(--mono); text-align: right; font-variant-numeric: tabular-nums; }

            .foot {
                display: flex;
                justify-content: space-between;
                gap: 12px;
                flex-wrap: wrap;
                margin-top: 26px;
                color: var(--muted);
                font: 11px/1.6 var(--mono);
                letter-spacing: 0.04em;
            }

            @keyframes page-in { from { opacity: 0; } to { opacity: 1; } }
            @keyframes rise { from { opacity: 0; transform: translateY(12px); } to { opacity: 1; transform: none; } }
            @keyframes row-in { from { opacity: 0; transform: translateY(6px); } to { opacity: 1; transform: none; } }
            @keyframes pulse {
                0% { box-shadow: 0 0 0 0 rgba(184, 212, 138, 0.5); }
                70% { box-shadow: 0 0 0 9px rgba(184, 212, 138, 0); }
                100% { box-shadow: 0 0 0 0 rgba(184, 212, 138, 0); }
            }
            @keyframes blink { 50% { opacity: 0.35; } }
            @keyframes grid-drift { from { transform: translate3d(0, 0, 0); } to { transform: translate3d(-18px, 12px, 0); } }

            @media (max-width: 640px) {
                body { padding-top: 30px; }
                .stats { grid-template-columns: 1fr 1fr; }
                .rate { grid-template-columns: 1fr; }
                .ring { width: 96px; height: 96px; }
                .rate-txt .big { font-size: 28px; }
            }
            @media (prefers-reduced-motion: reduce) {
                *, *::before, *::after {
                    animation-duration: 0.001ms !important;
                    animation-iteration-count: 1 !important;
                    transition-duration: 0.001ms !important;
                }
            }
            """;

    private static final String ADMIN_JS = """
            (function () {
                function animate() {
                    document.querySelectorAll("[data-w]").forEach(function (el) {
                        var w = el.getAttribute("data-w");
                        el.style.width = "0%";
                        requestAnimationFrame(function () {
                            requestAnimationFrame(function () { el.style.width = w + "%"; });
                        });
                    });
                    var ring = document.querySelector(".ring-bar");
                    if (ring) {
                        var p = Math.max(0, Math.min(100, parseFloat(ring.getAttribute("data-p")) || 0));
                        var c = 2 * Math.PI * 45;
                        ring.style.strokeDasharray = c;
                        ring.style.strokeDashoffset = c;
                        requestAnimationFrame(function () {
                            requestAnimationFrame(function () {
                                ring.style.strokeDashoffset = c * (1 - p / 100);
                            });
                        });
                    }
                }
                if (document.readyState === "complete") { animate(); }
                else { window.addEventListener("load", animate); }
            })();
            """;

    private String adminPage(Stats.Snapshot snapshot, List<TokenService.SessionInfo> sessions) {
        long passed = snapshot.passed();
        long failed = snapshot.failed();
        double rate = snapshot.successRate();
        double clamped = Math.max(0, Math.min(100, rate));
        String percent = percent(rate);
        double circumference = 2 * Math.PI * 45;
        long maxFailures = 0;
        for (Stats.Entry entry : snapshot.topIps()) {
            maxFailures = Math.max(maxFailures, entry.failures());
        }

        StringBuilder html = new StringBuilder(16384);
        html.append("<!doctype html><html lang=\"ru\"><head><meta charset=\"utf-8\">")
                .append("<meta http-equiv=\"refresh\" content=\"10\">")
                .append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">")
                .append("<title>IV · VERIFY — панель</title><style>")
                .append(ADMIN_CSS)
                .append("</style></head><body><main>");

        html.append("<header class=\"top\"><div class=\"brand\"><h1>IV <em>·</em> VERIFY</h1>")
                .append("<p>панель наблюдения</p></div><div class=\"meta\">")
                .append("<span class=\"stamp\">").append(STAMP.format(ZonedDateTime.now()))
                .append("</span><span class=\"live\"><i class=\"dot\"></i>live · обновление 10 с")
                .append("</span></div></header>");

        html.append("<section class=\"stats\">");
        card(html, "pass", "прошли", Long.toString(passed), "подтверждено");
        card(html, "fail", "не прошли", Long.toString(failed), "отказов");
        card(html, "", "среднее время", seconds(snapshot.averageMillis()), "на проверку");
        card(html, "", "активные сессии", Integer.toString(sessions.size()), "сейчас на сайте");
        html.append("</section>");

        html.append("<section class=\"rate\"><div class=\"ring\"><svg viewBox=\"0 0 120 120\" aria-hidden=\"true\">")
                .append("<circle class=\"track\" cx=\"60\" cy=\"60\" r=\"45\"></circle>")
                .append("<circle class=\"ring-bar\" cx=\"60\" cy=\"60\" r=\"45\" data-p=\"")
                .append(cssNumber(clamped)).append("\" style=\"stroke-dasharray:")
                .append(cssNumber(circumference)).append(";stroke-dashoffset:")
                .append(cssNumber(circumference * (1 - clamped / 100))).append("\"></circle>")
                .append("</svg><div class=\"ring-num\">").append(percent).append("</div></div>")
                .append("<div class=\"rate-txt\"><h2>успешность проверок</h2>")
                .append("<div class=\"line\"><span class=\"big\">").append(percent).append("</span>")
                .append("<span class=\"legend\"><span><i class=\"lg ok\"></i>прошли ")
                .append(passed).append("</span><span><i class=\"lg bad\"></i>не прошли ")
                .append(failed).append("</span></span></div>")
                .append("<div class=\"meter\"><i data-w=\"").append(cssNumber(clamped))
                .append("\" style=\"width:").append(cssNumber(clamped)).append("%\"></i></div>")
                .append("<p class=\"hint\">доля подтверждённых входов за всё время</p></div></section>");

        html.append("<section class=\"panel\"><div class=\"panel-head\"><h2>отказы по IP</h2>")
                .append("<span>").append(snapshot.topIps().isEmpty() ? "чисто"
                        : snapshot.topIps().size() + " в списке").append("</span></div>");
        if (snapshot.topIps().isEmpty()) {
            html.append("<div class=\"empty\">отказов не было</div>");
        } else {
            html.append("<div class=\"scroll\"><table><thead><tr><th>IP</th><th>частота</th>")
                    .append("<th class=\"right\">отказов</th></tr></thead><tbody>");
            for (Stats.Entry entry : snapshot.topIps()) {
                double share = maxFailures == 0 ? 0 : entry.failures() * 100.0 / maxFailures;
                html.append("<tr><td class=\"ip\">").append(escapeHtml(entry.ip()))
                        .append("</td><td><div class=\"bar\"><i data-w=\"").append(cssNumber(share))
                        .append("\" style=\"width:").append(cssNumber(share))
                        .append("%\"></i></div></td><td class=\"right num\">")
                        .append(entry.failures()).append("</td></tr>");
            }
            html.append("</tbody></table></div>");
        }
        html.append("</section>");

        html.append("<section class=\"panel\"><div class=\"panel-head\"><h2>активные сессии</h2>")
                .append("<span>").append(sessions.size()).append("</span></div>");
        if (sessions.isEmpty()) {
            html.append("<div class=\"empty\">активных сессий нет</div>");
        } else {
            html.append("<div class=\"scroll\"><table><thead><tr><th>игрок</th><th>IP</th>")
                    .append("<th>открыта</th><th>осталось</th><th class=\"right\">попытки</th>")
                    .append("<th class=\"right\">пазл</th></tr></thead><tbody>");
            for (TokenService.SessionInfo session : sessions) {
                long left = Math.max(0, (session.expiresAt() - System.currentTimeMillis()) / 1000);
                html.append("<tr><td class=\"name\">").append(escapeHtml(session.name()))
                        .append("</td><td class=\"ip\">").append(escapeHtml(session.ip()))
                        .append("</td><td class=\"dim\">").append(clock(session.issuedAt()))
                        .append("</td><td><span class=\"clock")
                        .append(left <= 60 ? " urgent" : "").append("\">")
                        .append(String.format(Locale.ROOT, "%02d:%02d", left / 60, left % 60))
                        .append("</span></td><td class=\"right num\">").append(session.attempts())
                        .append("</td><td><div class=\"cell-end\"><span class=\"dim num\">")
                        .append(session.puzzleAttempts()).append("</span>")
                        .append(session.unlocked()
                                ? "<span class=\"pill ok\">открыт</span>"
                                : "<span class=\"pill bad\">закрыт</span>")
                        .append("</div></td></tr>");
            }
            html.append("</tbody></table></div>");
        }
        html.append("</section>");
        appendAnalyticsPanels(html);

        html.append("<section class=\"panel\"><div class=\"panel-head\"><h2>горячие зоны пазла</h2>")
                .append("<span>куда чаще ставят ползунок (боты?)</span></div>");
        List<Analytics.Count> heat = analytics.heatmapRows();
        if (heat.isEmpty()) {
            html.append("<div class=\"empty\">данных пока нет</div>");
        } else {
            int maxHeat = 0;
            for (Analytics.Count count : heat) {
                maxHeat = Math.max(maxHeat, (int) count.count);
            }
            html.append("<div class=\"scroll\"><table><thead><tr><th>зона</th>")
                    .append("<th>частота</th><th class=\"right\">попаданий</th></tr></thead><tbody>");
            for (Analytics.Count count : heat) {
                double share = maxHeat == 0 ? 0 : count.count * 100.0 / maxHeat;
                html.append("<tr><td class=\"dim\">").append(escapeHtml(count.key))
                        .append("</td><td><div class=\"bar\"><i data-w=\"").append(cssNumber(share))
                        .append("\" style=\"width:").append(cssNumber(share))
                        .append("%\"></i></div></td><td class=\"right num\">")
                        .append(count.count).append("</td></tr>");
            }
            html.append("</tbody></table></div>");
        }
        html.append("</section>");

        html.append("<footer class=\"foot\"><span>IV-Verify · панель наблюдения</span>")
                .append("<span>обновление каждые 10 секунд · доступ по Basic-авторизации</span></footer>")
                .append("</main><script>").append(ADMIN_JS).append("</script></body></html>");
        return html.toString();
    }

    private void appendAnalyticsPanels(StringBuilder html) {
        List<Analytics.Count> funnel = analytics.funnel();
        html.append("<section class=\"panel\"><div class=\"panel-head\"><h2>воронка</h2>")
                .append("<span>ссылка → пазл → решено</span></div><div class=\"funnel\">");
        long funnelBase = 0;
        for (Analytics.Count count : funnel) {
            if (count.key.equals("links")) {
                funnelBase = count.count;
            }
        }
        if (funnelBase == 0) {
            html.append("<div class=\"empty\">событий ещё нет</div>");
        } else {
            for (Analytics.Count count : funnel) {
                double share = count.count == 0 ? 0 : count.count * 100.0 / funnelBase;
                String label = switch (count.key) {
                    case "links" -> "отправлено ссылок";
                    case "puzzle" -> "показан пазл";
                    case "solved" -> "решено";
                    case "failed" -> "провалено";
                    default -> count.key;
                };
                html.append("<div class=\"frow\"><span class=\"flabel\">").append(label)
                        .append("</span><div class=\"bar\"><i data-w=\"").append(cssNumber(share))
                        .append("\" style=\"width:").append(cssNumber(share))
                        .append("%\"></i></div><span class=\"fnum\">").append(count.count)
                        .append("</span></div>");
            }
        }
        html.append("</div></section>");

        List<Analytics.Count> variants = analytics.variantStats();
        html.append("<section class=\"panel\"><div class=\"panel-head\"><h2>пазлы</h2>")
                .append("<span>показ / решено по картинке</span></div>");
        if (variants.isEmpty()) {
            html.append("<div class=\"empty\">показов ещё нет</div>");
        } else {
            html.append("<div class=\"scroll\"><table><thead><tr><th>картинка</th>")
                    .append("<th>показ</th><th>решено</th><th class=\"right\">% успеха</th>")
                    .append("</tr></thead><tbody>");
            for (Analytics.Count count : variants) {
                if (!count.key.endsWith(":solved")) {
                    long shown = count.count;
                    String variantId = count.key.replace("variant:", "");
                    long solved = 0;
                    for (Analytics.Count solvedCount : variants) {
                        if (solvedCount.key.equals(count.key + ":solved")) {
                            solved = solvedCount.count;
                            break;
                        }
                    }
                    double success = shown == 0 ? 0 : solved * 100.0 / shown;
                    html.append("<tr><td class=\"dim\">").append(escapeHtml(variantId))
                            .append("</td><td class=\"num\">").append(shown)
                            .append("</td><td class=\"num\">").append(solved)
                            .append("</td><td class=\"right num\">")
                            .append(cssNumber(success)).append("%</td></tr>");
                }
            }
            html.append("</tbody></table></div>");
        }
        html.append("</section>");

        List<Analytics.Count> reasons = analytics.reasonStats();
        html.append("<section class=\"panel\"><div class=\"panel-head\"><h2>причины отказов</h2>")
                .append("<span>за последние события</span></div>");
        if (reasons.isEmpty()) {
            html.append("<div class=\"empty\">отказов нет</div>");
        } else {
            long maxReason = 0;
            for (Analytics.Count count : reasons) {
                maxReason = Math.max(maxReason, count.count);
            }
            html.append("<div class=\"scroll\"><table><thead><tr><th>причина</th>")
                    .append("<th>частота</th><th class=\"right\">всего</th></tr></thead><tbody>");
            for (Analytics.Count count : reasons) {
                double share = maxReason == 0 ? 0 : count.count * 100.0 / maxReason;
                html.append("<tr><td class=\"dim\">").append(escapeHtml(count.key))
                        .append("</td><td><div class=\"bar\"><i data-w=\"").append(cssNumber(share))
                        .append("\" style=\"width:").append(cssNumber(share))
                        .append("%\"></i></div></td><td class=\"right num\">")
                        .append(count.count).append("</td></tr>");
            }
            html.append("</tbody></table></div>");
        }
        html.append("</section>");
    }

    private static void card(StringBuilder html, String tone, String label, String value,
            String caption) {
        html.append("<article class=\"card");
        if (!tone.isEmpty()) {
            html.append(' ').append(tone);
        }
        html.append("\"><span class=\"k\">").append(label).append("</span><span class=\"v\">")
                .append(value).append("</span><span class=\"c\">").append(caption)
                .append("</span></article>");
    }

    private static String percent(double value) {
        return String.format(Locale.ROOT, "%.1f", value).replace('.', ',') + "%";
    }

    private static String cssNumber(double value) {
        return String.format(Locale.ROOT, "%.2f", value);
    }

    private static String seconds(long millis) {
        if (millis <= 0) {
            return "—";
        }
        return String.format(Locale.ROOT, "%.1f с", millis / 1000.0);
    }

    private static String clock(long millis) {
        return TIME.format(Instant.ofEpochMilli(millis).atZone(ZoneId.systemDefault()));
    }

    private void sendJson(Ctx ctx, int status, String json) {
        send(ctx, status, "application/json; charset=utf-8",
                json.getBytes(StandardCharsets.UTF_8), "no-store");
    }

    private void sendText(Ctx ctx, int status, String contentType, String text) {
        send(ctx, status, contentType, text.getBytes(StandardCharsets.UTF_8), "no-store");
    }

    private static final String DEFAULT_CSP = "default-src 'self'; img-src 'self' data:; "
            + "style-src 'self'; script-src 'self'; connect-src 'self'; base-uri 'none'; "
            + "form-action 'none'; frame-ancestors 'none'";

    private void send(Ctx ctx, int status, String contentType, byte[] body, String cache) {
        send(ctx, status, contentType, body, cache, DEFAULT_CSP);
    }

    private void send(Ctx ctx, int status, String contentType, byte[] body, String cache,
            String csp) {
        if (ctx.responded) {
            return;
        }
        ctx.responded = true;
        HttpFields.Mutable headers = ctx.response.getHeaders();
        headers.put(HttpHeader.CONTENT_TYPE, contentType);
        headers.put(HttpHeader.CACHE_CONTROL, cache);
        headers.put("X-Content-Type-Options", "nosniff");
        headers.put("Referrer-Policy", "no-referrer");
        headers.put("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
        headers.put("Cross-Origin-Opener-Policy", "same-origin");
        headers.put("Cross-Origin-Resource-Policy", "same-origin");
        headers.put("X-Frame-Options", "DENY");
        if (ctx.secure()) {
            headers.put("Strict-Transport-Security", "max-age=31536000");
        }
        headers.put("Content-Security-Policy", csp);
        ctx.response.setStatus(status);
        boolean head = "HEAD".equalsIgnoreCase(ctx.method);
        ctx.response.write(true, head ? BufferUtil.EMPTY_BUFFER : ByteBuffer.wrap(body), ctx.callback);
    }

    private void setBrowserCookie(Ctx ctx, String value, long expiresAt) {
        long maxAge = Math.max(60L, (expiresAt - System.currentTimeMillis()) / 1000L);
        StringBuilder cookie = new StringBuilder();
        cookie.append(BROWSER_COOKIE).append('=').append(value)
                .append("; Path=/; HttpOnly; SameSite=Strict; Max-Age=")
                .append(maxAge);
        if (ctx.secure()) {
            cookie.append("; Secure");
        }
        ctx.response.getHeaders().add(HttpHeader.SET_COOKIE, cookie.toString());
    }

    private boolean sameOrigin(Ctx ctx, String origin) {
        try {
            String authority = URI.create(origin).getAuthority();
            if (authority == null) {
                return false;
            }
            String expected = settings.allowedHosts.isEmpty() ? null : settings.allowedHosts.get(0);
            if (expected != null) {
                return expected.equalsIgnoreCase(authority);
            }
            String host = ctx.header("Host");
            return host != null && authority.equalsIgnoreCase(host);
        } catch (IllegalArgumentException exception) {
            return false;
        }
    }

    private static boolean inSubnet(String ip, String cidr) {
        int slash = cidr.indexOf('/');
        String base = cidr.substring(0, slash).trim();
        int bits;
        try {
            bits = Integer.parseInt(cidr.substring(slash + 1).trim());
        } catch (NumberFormatException exception) {
            throw new IllegalArgumentException(cidr);
        }
        byte[] address = literal(ip);
        byte[] network = literal(base);
        if (address == null || network == null || address.length != network.length) {
            return false;
        }
        int total = address.length * 8;
        if (bits < 0 || bits > total) {
            throw new IllegalArgumentException(cidr);
        }
        int full = bits / 8;
        for (int index = 0; index < full; index++) {
            if (address[index] != network[index]) {
                return false;
            }
        }
        int remainder = bits % 8;
        if (remainder == 0) {
            return true;
        }
        int mask = 0xFF << (8 - remainder);
        return (address[full] & mask) == (network[full] & mask);
    }

    private static byte[] literal(String value) {
        try {
            return java.net.InetAddress.getByName(value.trim()).getAddress();
        } catch (java.net.UnknownHostException | SecurityException exception) {
            return null;
        }
    }

    private static String stringField(String body, String key) {
        Matcher matcher = STRING_FIELD.matcher(body);
        while (matcher.find()) {
            if (matcher.group(1).equals(key)) {
                return matcher.group(2);
            }
        }
        return null;
    }

    private static Long longField(String body, String key) {
        Matcher matcher = NUMBER_FIELD.matcher(body);
        while (matcher.find()) {
            if (matcher.group(1).equals(key)) {
                try {
                    return Long.parseLong(matcher.group(2));
                } catch (NumberFormatException exception) {
                    return null;
                }
            }
        }
        return null;
    }

    private static String shortId(String token) {
        String clean = token.replaceAll("[^A-Za-z0-9]", "");
        String upper = clean.substring(0, Math.min(8, clean.length())).toUpperCase(Locale.ROOT);
        if (upper.length() <= 4) {
            return upper;
        }
        return upper.substring(0, 4) + "·" + upper.substring(4);
    }

    private static String escapeHtml(String value) {
        if (value == null || value.isEmpty()) {
            return "";
        }
        return value
                .replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;")
                .replace("'", "&#39;");
    }

    private static String resource(String path) {
        try (InputStream input = WebServer.class.getClassLoader().getResourceAsStream(path)) {
            if (input == null) {
                throw new IllegalStateException("Missing resource: " + path);
            }
            return new String(input.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException exception) {
            throw new IllegalStateException("Cannot read resource: " + path, exception);
        }
    }

    private static byte[] resourceBytes(String path) {
        try (InputStream input = WebServer.class.getClassLoader().getResourceAsStream(path)) {
            if (input == null) {
                throw new IllegalStateException("Missing resource: " + path);
            }
            return input.readAllBytes();
        } catch (IOException exception) {
            throw new IllegalStateException("Cannot read resource: " + path, exception);
        }
    }

    private static final class Ctx {
        final Request request;
        final Response response;
        final Callback callback;
        final String path;
        final String method;
        final List<String> trustedProxies;
        final int forwardedHops;
        boolean responded;

        Ctx(Request request, Response response, Callback callback,
                List<String> trustedProxies, int forwardedHops) {
            this.request = request;
            this.response = response;
            this.callback = callback;
            this.trustedProxies = trustedProxies;
            this.forwardedHops = forwardedHops;
            String value = request.getHttpURI().getPath();
            this.path = value == null || value.isEmpty() ? "/" : value;
            this.method = request.getMethod();
        }

        String header(String name) {
            return request.getHeaders().get(name);
        }

        String cookie(String name) {
            String header = header("Cookie");
            if (header == null) {
                return null;
            }
            for (String part : header.split(";")) {
                String trimmed = part.trim();
                int equals = trimmed.indexOf('=');
                if (equals > 0 && trimmed.substring(0, equals).equals(name)) {
                    return trimmed.substring(equals + 1);
                }
            }
            return null;
        }

        String remoteIp() {
            String socketIp = rawSocketIp();
            if (socketIp == null) {
                return null;
            }
            if (trustedProxies.isEmpty() || !isTrustedProxy(socketIp)) {
                return socketIp;
            }
            String forwarded = header("X-Forwarded-For");
            if (forwarded == null || forwarded.isBlank()) {
                return socketIp;
            }
            String[] hops = forwarded.split(",");
            int limit = Math.min(hops.length, Math.max(1, forwardedHops));
            for (int index = hops.length - 1; index >= hops.length - limit; index--) {
                String candidate = cleanAddress(hops[index].trim());
                if (!candidate.isEmpty() && !isTrustedProxy(candidate)) {
                    return candidate;
                }
            }
            return socketIp;
        }

        private static String cleanAddress(String value) {
            String ip = value;
            if (ip.startsWith("::ffff:")) {
                ip = ip.substring(7);
            }
            int zone = ip.indexOf('%');
            if (zone > 0) {
                ip = ip.substring(0, zone);
            }
            return ip;
        }

        private String rawSocketIp() {
            if (!(request.getConnectionMetaData().getRemoteSocketAddress()
                    instanceof InetSocketAddress address)) {
                return null;
            }
            if (address.getAddress() == null) {
                return null;
            }
            return address.getAddress().getHostAddress();
        }

        private boolean isTrustedProxy(String value) {
            if (value == null || value.isBlank()) {
                return false;
            }
            String ip = value;
            if (ip.startsWith("::ffff:")) {
                ip = ip.substring(7);
            }
            int zone = ip.indexOf('%');
            if (zone > 0) {
                ip = ip.substring(0, zone);
            }
            for (String entry : trustedProxies) {
                if (entry.indexOf('/') > 0) {
                    try {
                        if (inSubnet(ip, entry)) {
                            return true;
                        }
                    } catch (IllegalArgumentException ignored) {
                    }
                } else if (entry.equalsIgnoreCase(ip) || entry.equals(value)) {
                    return true;
                }
            }
            return false;
        }

        boolean secure() {
            String proto = header("X-Forwarded-Proto");
            return request.isSecure() || (proto != null && proto.equalsIgnoreCase("https"));
        }

        byte[] body(int max) throws IOException {
            ByteBuffer buffer = Content.Source.asByteBuffer(request);
            if (buffer == null || !buffer.hasRemaining()) {
                return new byte[0];
            }
            if (buffer.remaining() > max) {
                throw new IOException("body too large");
            }
            byte[] data = new byte[buffer.remaining()];
            buffer.get(data);
            return data;
        }
    }
}
