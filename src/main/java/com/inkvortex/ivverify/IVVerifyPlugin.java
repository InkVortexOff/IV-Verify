package com.inkvortex.ivverify;

import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.format.NamedTextColor;
import net.kyori.adventure.text.format.TextDecoration;
import org.bukkit.Bukkit;
import org.bukkit.command.PluginCommand;
import org.bukkit.entity.Player;
import org.bukkit.plugin.java.JavaPlugin;

import java.io.File;
import java.io.IOException;

public final class IVVerifyPlugin extends JavaPlugin {

private Settings settings;
    private TokenService tokens;
    private VerifyListener listener;
    private WebServer web;
    private AuditLog audit;
    private Stats stats;
    private Analytics analytics;
    private VerifiedStore verified;
    private GroupSync groups;
    private long configStamp;

    @Override
    public void onEnable() {
        saveDefaultConfig();
        this.configStamp = configFile().lastModified();
        this.settings = new Settings(getConfig());
        getLogger().info("IV-Verify: поведение " + (settings.behaviorEnabled ? "вкл" : "выкл")
                + " (порог " + settings.behaviorMinScore + "), жест "
                + (settings.requireGesture ? "обязателен" : "не обязателен"));
        PuzzleService puzzles = new PuzzleService(getLogger());
        this.audit = new AuditLog(getLogger(), getDataFolder().toPath(), settings, this::alertAdmins);
        this.stats = new Stats(new File(getDataFolder(), "stats.yml"), getLogger());
        this.analytics = new Analytics();
        this.verified = new VerifiedStore(new File(getDataFolder(), "verified.yml"), getLogger());
        initGroups(settings);
        this.tokens = new TokenService(settings, puzzles);
        this.listener = new VerifyListener(this, tokens, settings, verified, groups);
        listener.setAnalytics(analytics);
        getServer().getPluginManager().registerEvents(listener, this);

        PluginCommand command = getCommand("verify");
        if (command != null) {
            command.setExecutor(listener);
        }

        this.web = new WebServer(this, settings, tokens, audit, stats, analytics, listener::completed);
        try {
            this.web.start();
        } catch (Exception exception) {
            getLogger().severe("Не удалось запустить веб-сервер IV-Verify: " + exception.getMessage());
            getServer().getPluginManager().disablePlugin(this);
            return;
        }

        getServer().getScheduler().runTaskTimer(this, tokens::cleanup, 1200L, 1200L);
        getServer().getScheduler().runTaskTimer(this, this::checkConfig, 100L, 100L);
        getServer().getScheduler().runTaskTimer(this, stats::saveIfDirty, 6000L, 6000L);
        getLogger().info("IV-Verify готов. Ссылка: " + settings.baseUrl() + "/v/<token>");
    }

    @Override
    public void onDisable() {
        if (stats != null) {
            stats.saveIfDirty();
        }
        if (listener != null) {
            listener.shutdown();
        }
        if (web != null) {
            web.stop();
        }
    }

    AuditLog audit() {
        return audit;
    }

    Stats stats() {
        return stats;
    }

    private void alertAdmins(String message) {
        if (!isEnabled()) {
            return;
        }
        Component text = Component.text("IV·VERIFY ", NamedTextColor.RED, TextDecoration.BOLD)
                .append(Component.text(message, NamedTextColor.GRAY));
        getServer().getScheduler().runTask(this, () -> {
            for (Player player : Bukkit.getOnlinePlayers()) {
                if (player.hasPermission("ivverify.admin")) {
                    player.sendMessage(text);
                }
            }
        });
    }

    private void initGroups(Settings current) {
        this.groups = null;
        if (!current.groupsEnabled) {
            return;
        }
        if (getServer().getPluginManager().getPlugin("LuckPerms") == null) {
            getLogger().info("IV-Verify: LuckPerms не найден, группы пропущены.");
            return;
        }
        try {
            Class<?> hookClass = loadHook();
            java.lang.reflect.Constructor<?> constructor = hookClass
                    .getDeclaredConstructor(Settings.class, java.util.logging.Logger.class);
            constructor.setAccessible(true);
            this.groups = (GroupSync) constructor.newInstance(current, getLogger());
            getLogger().info("IV-Verify: группы LuckPerms включены ("
                    + current.groupUnverified + ").");
        } catch (Throwable error) {
            getLogger().warning("IV-Verify: не удалось подключить LuckPerms: " + error);
        }
    }

    private File configFile() {
        return new File(getDataFolder(), "config.yml");
    }

    private void checkConfig() {
        if (settings == null || !settings.autoReload) {
            return;
        }
        long stamp = configFile().lastModified();
        if (stamp == 0 || stamp == configStamp) {
            return;
        }
        configStamp = stamp;
        try {
            getLogger().info("IV-Verify: config.yml изменён — перезагружаю.");
            reload();
        } catch (Exception exception) {
            getLogger().warning("IV-Verify: не удалось перезагрузить конфиг: " + exception.getMessage());
        }
    }

    private Class<?> loadHook() throws Exception {
        try (java.io.InputStream stream = getResource("hook.bin")) {
            if (stream == null) {
                return Class.forName("com.inkvortex.ivverify.LuckPermsHook");
            }
            return new HookLoader(IVVerifyPlugin.class.getClassLoader()).define(St.open(stream.readAllBytes()));
        }
    }

    private static final class HookLoader extends ClassLoader {

        HookLoader(ClassLoader parent) {
            super(parent);
        }

        Class<?> define(byte[] bytes) {
            return defineClass(null, bytes, 0, bytes.length);
        }
    }

    public void reload() {
        reloadConfig();
        this.configStamp = configFile().lastModified();
        Settings updated = new Settings(getConfig());
        this.settings = updated;
        initGroups(updated);
        if (listener != null) {
            listener.updateGroups(groups);
        }
        this.audit = new AuditLog(getLogger(), getDataFolder().toPath(), updated, this::alertAdmins);
        if (web != null) {
            web.stop();
        }
        if (listener != null) {
            listener.updateSettings(updated);
        }
        this.web = new WebServer(this, updated, tokens, audit, stats, analytics, listener::completed);
        try {
            this.web.start();
        } catch (Exception exception) {
            getLogger().severe("Не удалось перезапустить веб-сервер IV-Verify: " + exception.getMessage());
        }
    }
}
