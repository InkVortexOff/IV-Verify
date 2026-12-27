package com.inkvortex.ivverify;

import org.bukkit.configuration.ConfigurationSection;
import org.bukkit.configuration.file.YamlConfiguration;

import java.io.File;
import java.io.IOException;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.logging.Logger;

final class VerifiedStore {

    private final File file;
    private final Logger logger;
    private final Map<UUID, Long> stamps = new ConcurrentHashMap<>();
    private volatile boolean dirty;

    VerifiedStore(File file, Logger logger) {
        this.file = file;
        this.logger = logger;
        load();
    }

    Long get(UUID uuid) {
        return stamps.get(uuid);
    }

    void put(UUID uuid, long at) {
        stamps.put(uuid, at);
        dirty = true;
    }

    void remove(UUID uuid) {
        if (stamps.remove(uuid) != null) {
            dirty = true;
        }
    }

    void prune(long maxAgeMillis) {
        long now = System.currentTimeMillis();
        if (stamps.entrySet().removeIf(entry -> now - entry.getValue() > maxAgeMillis)) {
            dirty = true;
        }
    }

    void saveIfDirty() {
        if (dirty) {
            save();
        }
    }

    synchronized void save() {
        YamlConfiguration yaml = new YamlConfiguration();
        stamps.forEach((uuid, at) -> yaml.set("verified." + uuid, at));
        try {
            File parent = file.getParentFile();
            if (parent != null) {
                parent.mkdirs();
            }
            yaml.save(file);
            dirty = false;
        } catch (IOException exception) {
            logger.warning("IV-Verify: не удалось сохранить verified.yml: " + exception.getMessage());
        }
    }

    private void load() {
        if (file == null || !file.isFile()) {
            return;
        }
        YamlConfiguration yaml = YamlConfiguration.loadConfiguration(file);
        ConfigurationSection section = yaml.getConfigurationSection("verified");
        if (section == null) {
            return;
        }
        for (String key : section.getKeys(false)) {
            try {
                long at = section.getLong(key, 0L);
                if (at > 0L) {
                    stamps.put(UUID.fromString(key), at);
                }
            } catch (IllegalArgumentException ignored) {
            }
        }
    }
}
