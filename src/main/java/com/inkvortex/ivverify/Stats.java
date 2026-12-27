package com.inkvortex.ivverify;

import org.bukkit.configuration.ConfigurationSection;
import org.bukkit.configuration.file.YamlConfiguration;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.logging.Logger;

final class Stats {

    record Entry(String ip, long failures) {
    }

    record Snapshot(long passed, long failed, long averageMillis, List<Entry> topIps) {
        long total() {
            return passed + failed;
        }

        double successRate() {
            long total = total();
            return total == 0 ? 0 : (passed * 100.0) / total;
        }
    }

    private static final int TOP_LIMIT = 8;
    private static final int SAVE_LIMIT = 500;

    private final File file;
    private final Logger logger;
    private final AtomicLong passed = new AtomicLong();
    private final AtomicLong failed = new AtomicLong();
    private final AtomicLong totalMillis = new AtomicLong();
    private final AtomicLong timed = new AtomicLong();
    private final Map<String, AtomicLong> byIp = new ConcurrentHashMap<>();
    private volatile boolean dirty;

    Stats(File file, Logger logger) {
        this.file = file;
        this.logger = logger;
        load();
    }

    void pass(long millis) {
        passed.incrementAndGet();
        if (millis > 0) {
            totalMillis.addAndGet(millis);
            timed.incrementAndGet();
        }
        dirty = true;
    }

    void fail(String ip) {
        failed.incrementAndGet();
        if (ip != null && !ip.isBlank()) {
            byIp.computeIfAbsent(ip, key -> new AtomicLong()).incrementAndGet();
        }
        dirty = true;
    }

    Snapshot snapshot() {
        List<Entry> entries = new ArrayList<>();
        byIp.forEach((ip, count) -> entries.add(new Entry(ip, count.get())));
        entries.sort(Comparator.comparingLong(Entry::failures).reversed());
        List<Entry> top = entries.size() > TOP_LIMIT ? entries.subList(0, TOP_LIMIT) : entries;
        long average = timed.get() == 0 ? 0 : totalMillis.get() / timed.get();
        return new Snapshot(passed.get(), failed.get(), average, List.copyOf(top));
    }

    void saveIfDirty() {
        if (dirty) {
            save();
        }
    }

    synchronized void save() {
        YamlConfiguration yaml = new YamlConfiguration();
        yaml.set("passed", passed.get());
        yaml.set("failed", failed.get());
        yaml.set("total-millis", totalMillis.get());
        yaml.set("timed", timed.get());
        List<Map.Entry<String, AtomicLong>> entries = new ArrayList<>(byIp.entrySet());
        entries.sort((first, second) -> Long.compare(second.getValue().get(), first.getValue().get()));
        int limit = Math.min(entries.size(), SAVE_LIMIT);
        for (int index = 0; index < limit; index++) {
            Map.Entry<String, AtomicLong> entry = entries.get(index);
            yaml.set("ips." + entry.getKey(), entry.getValue().get());
        }
        try {
            File parent = file.getParentFile();
            if (parent != null) {
                parent.mkdirs();
            }
            yaml.save(file);
            dirty = false;
        } catch (IOException exception) {
            logger.warning("IV-Verify: не удалось сохранить stats.yml: " + exception.getMessage());
        }
    }

    private void load() {
        if (file == null || !file.isFile()) {
            return;
        }
        YamlConfiguration yaml = YamlConfiguration.loadConfiguration(file);
        passed.set(yaml.getLong("passed", 0L));
        failed.set(yaml.getLong("failed", 0L));
        totalMillis.set(yaml.getLong("total-millis", 0L));
        timed.set(yaml.getLong("timed", 0L));
        ConfigurationSection section = yaml.getConfigurationSection("ips");
        if (section == null) {
            return;
        }
        for (String key : section.getKeys(false)) {
            long value = section.getLong(key, 0L);
            if (value > 0) {
                byIp.put(key, new AtomicLong(value));
            }
        }
    }
}
