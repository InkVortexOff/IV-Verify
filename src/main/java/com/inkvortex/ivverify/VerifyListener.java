package com.inkvortex.ivverify;

import io.papermc.paper.event.player.AsyncChatEvent;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.event.ClickEvent;
import net.kyori.adventure.text.event.HoverEvent;
import net.kyori.adventure.text.format.NamedTextColor;
import net.kyori.adventure.text.format.TextColor;
import net.kyori.adventure.text.format.TextDecoration;
import net.kyori.adventure.title.Title;
import org.bukkit.Bukkit;
import org.bukkit.Location;
import org.bukkit.Sound;
import org.bukkit.boss.BarColor;
import org.bukkit.boss.BarStyle;
import org.bukkit.boss.BossBar;
import org.bukkit.command.Command;
import org.bukkit.command.CommandExecutor;
import org.bukkit.command.CommandSender;
import org.bukkit.entity.Player;
import org.bukkit.inventory.ItemStack;
import org.bukkit.inventory.PlayerInventory;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.block.BlockBreakEvent;
import org.bukkit.event.block.BlockPlaceEvent;
import org.bukkit.event.entity.EntityDamageByEntityEvent;
import org.bukkit.event.entity.EntityDamageEvent;
import org.bukkit.event.player.PlayerCommandPreprocessEvent;
import org.bukkit.event.player.PlayerDropItemEvent;
import org.bukkit.event.player.PlayerInteractEvent;
import org.bukkit.event.player.PlayerJoinEvent;
import org.bukkit.event.player.PlayerMoveEvent;
import org.bukkit.event.player.PlayerQuitEvent;
import org.bukkit.event.player.PlayerTeleportEvent;
import org.bukkit.scheduler.BukkitTask;

import java.time.Duration;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

public final class VerifyListener implements Listener, CommandExecutor {

    private static final TextColor ACCENT = TextColor.color(0xFF6B4A);
    private static final TextColor OK = TextColor.color(0xA9C97E);

    private final IVVerifyPlugin plugin;
    private final TokenService tokens;
    private final Map<UUID, Pending> pending = new ConcurrentHashMap<>();
    private final Map<UUID, Stash> stashed = new ConcurrentHashMap<>();
    private volatile Analytics analytics;
    private final VerifiedStore verified;
    private final BukkitTask ticker;
    private volatile Settings settings;
    private volatile GroupSync groups;
    private int saveTicks;

    VerifyListener(IVVerifyPlugin plugin, TokenService tokens, Settings settings,
                   VerifiedStore verified, GroupSync groups) {
        this.plugin = plugin;
        this.tokens = tokens;
        this.settings = settings;
        this.verified = verified;
        this.groups = groups;
        this.ticker = Bukkit.getScheduler().runTaskTimer(plugin, this::tick, 20L, 20L);
    }

    void updateGroups(GroupSync groups) {
        this.groups = groups;
    }

    void updateSettings(Settings settings) {
        this.settings = settings;
    }

    void setAnalytics(Analytics analytics) {
        this.analytics = analytics;
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onJoin(PlayerJoinEvent event) {
        Player player = event.getPlayer();
        if (player.hasPermission("ivverify.bypass")) {
            return;
        }
        if (isRecentlyVerified(player.getUniqueId())) {
            return;
        }
        beginVerification(player);
    }

    private void beginVerification(Player player) {
        clear(player.getUniqueId());
        GroupSync hook = groups;
        if (hook != null) {
            hook.unverified(player.getUniqueId());
        }
        TokenService.Session session = tokens.create(player);
        if (session == null) {
            player.sendMessage(Component.text("IV·VERIFY ", NamedTextColor.RED, TextDecoration.BOLD)
                    .append(Component.text("Слишком много активных проверок — попробуйте позже.",
                            NamedTextColor.GRAY)));
            return;
        }
        Analytics current = analytics;
        if (current != null) {
            current.linkSent(new Analytics.Event(System.currentTimeMillis(), session.ip,
                    player.getName(), Analytics.Stage.LINK_SENT, null,
                    null, null, null, false));
        }
        BossBar bar = Bukkit.createBossBar("IV·VERIFY", BarColor.WHITE, BarStyle.SOLID);
        bar.setProgress(1.0);
        bar.addPlayer(player);
        Pending entry = new Pending(session, bar, session.expiresAt - session.issuedAt,
                player.getLocation().clone(), player.isInvulnerable());
        pending.put(player.getUniqueId(), entry);
        stashInventory(player);
        if (!player.isInvulnerable()) {
            player.setInvulnerable(true);
        }
        sendLink(player, session, true);
        player.showTitle(Title.title(
                Component.text("IV·VERIFY", ACCENT),
                Component.text("Подтвердите вход по ссылке в чате", NamedTextColor.GRAY),
                Title.Times.times(Duration.ofMillis(250), Duration.ofSeconds(4), Duration.ofMillis(500))
        ));
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onQuit(PlayerQuitEvent event) {
        Player player = event.getPlayer();
        Pending entry = pending.remove(player.getUniqueId());
        if (entry == null) {
            return;
        }
        entry.bar.removeAll();
        restoreInventory(player);
        player.setInvulnerable(entry.wasInvulnerable);
        if (!entry.session.solved) {
            tokens.remove(entry.session);
        }
    }

    void completed(TokenService.Session session) {
        if (!tokens.receiptValid(session)) {
            return;
        }
        Analytics current = analytics;
        if (current != null) {
            current.solved(new Analytics.Event(System.currentTimeMillis(), session.ip,
                    session.name, Analytics.Stage.SOLVED, null,
                    session.puzzleVariant(), session.attempts.get(), session.lastSliderX, true));
        }
        verified.put(session.uuid, System.currentTimeMillis());
        verified.saveIfDirty();
        GroupSync hook = groups;
        if (hook != null) {
            hook.verified(session.uuid);
        }
        Pending entry = pending.remove(session.uuid);
        if (entry == null) {
            return;
        }
        entry.bar.removeAll();
        Player player = Bukkit.getPlayer(session.uuid);
        if (player == null || !player.isOnline()) {
            return;
        }
        restoreInventory(player);
        player.setInvulnerable(entry.wasInvulnerable);
        player.showTitle(Title.title(
                Component.text("ДОСТУП РАЗРЕШЁН", OK),
                Component.text("Хорошей игры", NamedTextColor.GRAY),
                Title.Times.times(Duration.ofMillis(200), Duration.ofSeconds(2), Duration.ofMillis(400))
        ));
        player.playSound(player.getLocation(), Sound.ENTITY_PLAYER_LEVELUP, 0.65f, 1.35f);
        player.sendMessage(Component.empty());
        player.sendMessage(Component.text("IV·VERIFY", ACCENT, TextDecoration.BOLD)
                .append(Component.text("  доступ открыт", NamedTextColor.GRAY)));
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onChat(AsyncChatEvent event) {
        Pending entry = pending.get(event.getPlayer().getUniqueId());
        if (entry == null) {
            return;
        }
        event.setCancelled(true);
        remind(event.getPlayer(), entry);
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onCommand(PlayerCommandPreprocessEvent event) {
        Pending entry = pending.get(event.getPlayer().getUniqueId());
        if (entry == null) {
            return;
        }
        String message = event.getMessage().trim();
        String root = message.isEmpty() ? "" : message.split("\\s+", 2)[0].toLowerCase(Locale.ROOT);
        if (settings.allowedCommands.contains(root)) {
            return;
        }
        event.setCancelled(true);
        remind(event.getPlayer(), entry);
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onInteract(PlayerInteractEvent event) {
        if (pending.containsKey(event.getPlayer().getUniqueId())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onBreak(BlockBreakEvent event) {
        if (pending.containsKey(event.getPlayer().getUniqueId())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onPlace(BlockPlaceEvent event) {
        if (pending.containsKey(event.getPlayer().getUniqueId())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onDrop(PlayerDropItemEvent event) {
        if (pending.containsKey(event.getPlayer().getUniqueId())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onDamage(EntityDamageEvent event) {
        if (event.getEntity() instanceof Player player && pending.containsKey(player.getUniqueId())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onDamageBy(EntityDamageByEntityEvent event) {
        if (event.getDamager() instanceof Player player && pending.containsKey(player.getUniqueId())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onMove(PlayerMoveEvent event) {
        Pending entry = pending.get(event.getPlayer().getUniqueId());
        if (entry == null || !settings.freezeMovement || event.getTo() == null) {
            return;
        }
        Location anchor = entry.anchor;
        Location to = event.getTo();
        if (!to.getWorld().equals(anchor.getWorld())) {
            event.setTo(anchor);
            return;
        }
        double radius = settings.freezeRadius;
        if (to.distanceSquared(anchor) > radius * radius) {
            event.setTo(event.getFrom());
        }
    }

    @EventHandler(priority = EventPriority.MONITOR, ignoreCancelled = true)
    public void onTeleport(PlayerTeleportEvent event) {
        Pending entry = pending.get(event.getPlayer().getUniqueId());
        if (entry != null && event.getTo() != null) {
            entry.anchor = event.getTo().clone();
        }
    }

    @Override
    public boolean onCommand(CommandSender sender, Command command, String label, String[] args) {
        boolean configReload = args.length > 0 && (args[0].equalsIgnoreCase("reload")
                || (args[0].equalsIgnoreCase("config") && args.length >= 2
                        && args[1].equalsIgnoreCase("reload")));
        if (configReload) {
            if (!sender.hasPermission("ivverify.admin")) {
                sender.sendMessage(Component.text("Недостаточно прав.", NamedTextColor.RED));
                return true;
            }
            plugin.reload();
            sender.sendMessage(Component.text("IV·VERIFY: конфигурация перезагружена.", NamedTextColor.GREEN));
            return true;
        }
        if (args.length > 0 && args[0].equalsIgnoreCase("stats")) {
            if (!sender.hasPermission("ivverify.admin")) {
                sender.sendMessage(Component.text("Недостаточно прав.", NamedTextColor.RED));
                return true;
            }
            Stats.Snapshot snapshot = plugin.stats().snapshot();
            sender.sendMessage(Component.text("IV·VERIFY — статистика", ACCENT, TextDecoration.BOLD));
            sender.sendMessage(Component.text("Прошли: " + snapshot.passed()
                    + " · Не прошли: " + snapshot.failed()
                    + String.format(Locale.ROOT, " · Успешность: %.1f%%", snapshot.successRate()),
                    NamedTextColor.GRAY));
            sender.sendMessage(Component.text("Среднее время: " + average(snapshot.averageMillis())
                    + " · Активных сессий: " + tokens.activeSessions().size(), NamedTextColor.GRAY));
            if (snapshot.topIps().isEmpty()) {
                sender.sendMessage(Component.text("Отказов не было.", NamedTextColor.GRAY));
            } else {
                sender.sendMessage(Component.text("Топ IP по отказам:", NamedTextColor.GRAY));
                for (Stats.Entry entry : snapshot.topIps()) {
                    sender.sendMessage(Component.text("  " + entry.ip() + " — " + entry.failures(),
                            NamedTextColor.DARK_GRAY));
                }
            }
            return true;
        }
        if (args.length > 0 && args[0].equalsIgnoreCase("config")) {
            sender.sendMessage(Component.text("Использование: /verify config reload", NamedTextColor.GRAY));
            return true;
        }
        if (args.length > 0) {
            boolean keyword = args[0].equalsIgnoreCase("player");
            String name = keyword ? (args.length >= 2 ? args[1] : null) : args[0];
            if (name == null) {
                sender.sendMessage(Component.text("Использование: /verify <ник>", NamedTextColor.GRAY));
                return true;
            }
            if (!sender.hasPermission("ivverify.admin")) {
                sender.sendMessage(Component.text("Нужны права ivverify.admin.", NamedTextColor.RED));
                return true;
            }
            Player target = findPlayer(name);
            if (target == null) {
                sender.sendMessage(Component.text("Игрок не найден.", NamedTextColor.RED));
                return true;
            }
            forceVerify(target);
            sender.sendMessage(Component.text("IV·VERIFY: " + target.getName() + " вызван на проверку.",
                    NamedTextColor.GREEN));
            return true;
        }
        if (!(sender instanceof Player player)) {
            sender.sendMessage(Component.text("Из консоли: /verify <ник>.", NamedTextColor.GRAY));
            return true;
        }
        Pending entry = pending.get(player.getUniqueId());
        if (entry == null) {
            player.sendMessage(Component.text("Подтверждение не требуется — доступ уже открыт.",
                    NamedTextColor.GREEN));
            return true;
        }
        sendLink(player, entry.session, true);
        return true;
    }

    private static Player findPlayer(String name) {
        Player exact = Bukkit.getPlayerExact(name);
        if (exact != null) {
            return exact;
        }
        for (Player online : Bukkit.getOnlinePlayers()) {
            if (online.getName().equalsIgnoreCase(name)) {
                return online;
            }
        }
        return null;
    }

    void shutdown() {
        ticker.cancel();
        verified.saveIfDirty();
        pending.values().forEach(entry -> {
            entry.bar.removeAll();
            Player player = Bukkit.getPlayer(entry.session.uuid);
            if (player != null) {
                restoreInventory(player);
                player.setInvulnerable(entry.wasInvulnerable);
            }
        });
        pending.clear();
    }

    private void clear(UUID uuid) {
        Pending previous = pending.remove(uuid);
        if (previous != null) {
            previous.bar.removeAll();
            tokens.remove(previous.session);
            Player player = Bukkit.getPlayer(uuid);
            if (player != null) {
                restoreInventory(player);
                player.setInvulnerable(previous.wasInvulnerable);
            }
        }
    }

    private boolean isRecentlyVerified(UUID uuid) {
        if (settings.verifyIntervalSeconds <= 0) {
            return false;
        }
        Long last = verified.get(uuid);
        if (last == null) {
            return false;
        }
        long age = System.currentTimeMillis() - last;
        if (age < settings.verifyIntervalSeconds * 1000L) {
            return true;
        }
        verified.remove(uuid);
        return false;
    }

    void forceVerify(Player player) {
        verified.remove(player.getUniqueId());
        verified.saveIfDirty();
        beginVerification(player);
    }

    private void remind(Player player, Pending entry) {
        long now = System.currentTimeMillis();
        if (now - entry.lastRemind < 10_000L) {
            return;
        }
        entry.lastRemind = now;
        Bukkit.getScheduler().runTask(plugin, () -> sendLink(player, entry.session, false));
    }

    private void sendLink(Player player, TokenService.Session session, boolean intro) {
        String url = settings.link(session.token);
        if (intro) {
            player.sendMessage(Component.empty());
            player.sendMessage(Component.text("IV·VERIFY", ACCENT, TextDecoration.BOLD)
                    .append(Component.text("  подтверждение входа", NamedTextColor.GRAY)));
        }
        player.sendMessage(Component.text("Откройте ссылку в браузере:", NamedTextColor.GRAY));
        player.sendMessage(Component.text(url, NamedTextColor.AQUA, TextDecoration.UNDERLINED)
                .clickEvent(ClickEvent.openUrl(url))
                .hoverEvent(HoverEvent.showText(Component.text("Открыть страницу подтверждения"))));
        long ttlSeconds = Math.max(1L, (session.expiresAt - session.issuedAt) / 1000L);
        player.sendMessage(Component.text("Действует " + ttl(ttlSeconds)
                + " · /verify — отправить снова", NamedTextColor.GRAY));
    }

    private void sendLinkLine(Player player, TokenService.Session session) {
        String url = settings.link(session.token);
        player.sendMessage(Component.text("→ ", NamedTextColor.DARK_GRAY)
                .append(Component.text(url, NamedTextColor.AQUA, TextDecoration.UNDERLINED)
                        .clickEvent(ClickEvent.openUrl(url))
                        .hoverEvent(HoverEvent.showText(Component.text("Открыть страницу подтверждения")))));
    }

    private void stashInventory(Player player) {
        UUID uuid = player.getUniqueId();
        if (stashed.containsKey(uuid)) {
            return;
        }
        PlayerInventory inventory = player.getInventory();
        ItemStack[] storage = inventory.getStorageContents();
        stashed.put(uuid, new Stash(storage, inventory.getArmorContents(),
                inventory.getItemInOffHand()));
        inventory.clear();
        inventory.setArmorContents(null);
        inventory.setItemInOffHand(null);
        player.updateInventory();
    }

    private void restoreInventory(Player player) {
        Stash stash = stashed.remove(player.getUniqueId());
        if (stash == null) {
            return;
        }
        PlayerInventory inventory = player.getInventory();
        inventory.setStorageContents(stash.storage());
        inventory.setArmorContents(stash.armor());
        inventory.setItemInOffHand(stash.offHand());
        player.updateInventory();
    }

    private void tick() {
        long now = System.currentTimeMillis();
        for (Pending entry : pending.values()) {
            Player player = Bukkit.getPlayer(entry.session.uuid);
            if (player == null || !player.isOnline()) {
                continue;
            }
            long left = entry.session.expiresAt - now;
            if (left <= 0) {
                timeout(player, entry);
                continue;
            }
            entry.bar.setProgress(Math.max(0.0, Math.min(1.0, left / (double) entry.total)));
            entry.bar.setTitle("IV·VERIFY — " + format(left));
            sendLinkLine(player, entry.session);
            if (!entry.finalWarn && left <= 15_000L) {
                entry.finalWarn = true;
                player.sendActionBar(Component.text("Подтвердите вход: осталось " + format(left),
                        NamedTextColor.RED));
            }
        }
        if (settings.verifyIntervalSeconds > 0 && settings.recheckOnline) {
            long interval = settings.verifyIntervalSeconds * 1000L;
            for (Player player : Bukkit.getOnlinePlayers()) {
                UUID uuid = player.getUniqueId();
                if (pending.containsKey(uuid) || player.hasPermission("ivverify.bypass")) {
                    continue;
                }
                Long last = verified.get(uuid);
                if (last != null && now - last >= interval) {
                    beginVerification(player);
                }
            }
        }
        if (++saveTicks >= 60) {
            saveTicks = 0;
            verified.prune(Math.max(3_600_000L, settings.verifyIntervalSeconds * 1000L));
            verified.saveIfDirty();
        }
    }

    private void timeout(Player player, Pending entry) {
        pending.remove(player.getUniqueId(), entry);
        entry.bar.removeAll();
        restoreInventory(player);
        tokens.remove(entry.session);
        player.setInvulnerable(entry.wasInvulnerable);
        player.kick(Component.text("Время подтверждения истекло.\n"
                + "Перезайдите на сервер и откройте новую ссылку.", NamedTextColor.RED));
    }

    private static String format(long millis) {
        long seconds = Math.max(0L, millis / 1000L);
        return String.format(Locale.ROOT, "%02d:%02d", seconds / 60L, seconds % 60L);
    }

    private static String average(long millis) {
        if (millis <= 0) {
            return "—";
        }
        return String.format(Locale.ROOT, "%.1f с", millis / 1000.0);
    }

    private static String ttl(long seconds) {
        if (seconds < 60) {
            return seconds + " сек";
        }
        return (seconds / 60) + " мин";
    }

    private record Stash(ItemStack[] storage, ItemStack[] armor, ItemStack offHand) {
    }

    private static final class Pending {
        final TokenService.Session session;
        final BossBar bar;
        final long total;
        final boolean wasInvulnerable;
        volatile Location anchor;
        volatile long lastRemind;
        boolean reminded;
        boolean finalWarn;

        Pending(TokenService.Session session, BossBar bar, long total, Location anchor,
                boolean wasInvulnerable) {
            this.session = session;
            this.bar = bar;
            this.total = total;
            this.anchor = anchor;
            this.wasInvulnerable = wasInvulnerable;
        }
    }
}
