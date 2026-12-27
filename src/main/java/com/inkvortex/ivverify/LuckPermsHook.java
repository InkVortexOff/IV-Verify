package com.inkvortex.ivverify;

import net.luckperms.api.LuckPerms;
import net.luckperms.api.LuckPermsProvider;
import net.luckperms.api.model.group.Group;
import net.luckperms.api.model.user.User;
import net.luckperms.api.node.Node;
import net.luckperms.api.node.NodeEqualityPredicate;
import net.luckperms.api.node.types.PrefixNode;

import java.util.UUID;
import java.util.logging.Logger;

public final class LuckPermsHook implements GroupSync {

    private final LuckPerms api;
    private final Logger logger;
    private final String unverified;
    private final String verified;
    private final String prefix;
    private final int weight;

    public LuckPermsHook(Settings settings, Logger logger) {
        this.api = LuckPermsProvider.get();
        this.logger = logger;
        this.unverified = settings.groupUnverified;
        this.verified = settings.groupVerified;
        this.prefix = settings.groupPrefix;
        this.weight = settings.groupWeight;
        if (settings.groupCreate) {
            ensureGroup();
        }
    }

    private void ensureGroup() {
        api.getGroupManager().loadGroup(unverified).thenCompose(optional -> {
            if (optional.isPresent()) {
                return java.util.concurrent.CompletableFuture.completedFuture(optional.get());
            }
            return api.getGroupManager().createAndLoadGroup(unverified);
        }).thenAccept(group -> {
            if (group == null) {
                return;
            }
            boolean changed = false;
            if (prefix != null && !prefix.isBlank()) {
                PrefixNode node = PrefixNode.builder(prefix, weight).build();
                if (group.data().contains(node, NodeEqualityPredicate.EXACT)
                        != net.luckperms.api.util.Tristate.TRUE) {
                    group.data().add(node);
                    changed = true;
                }
            }
            if (changed) {
                api.getGroupManager().saveGroup(group);
                logger.info("IV-Verify: группа " + unverified + " обновлена в LuckPerms.");
            }
        }).exceptionally(error -> {
            logger.warning("IV-Verify: не удалось создать группу " + unverified + ": " + error.getMessage());
            return null;
        });
    }

    @Override
    public void unverified(UUID uuid) {
        modify(uuid, true);
    }

    @Override
    public void verified(UUID uuid) {
        modify(uuid, false);
    }

    private void modify(UUID uuid, boolean markUnverified) {
        api.getUserManager().loadUser(uuid).thenAccept(user -> {
            if (user == null) {
                return;
            }
            Node unverifiedNode = Node.builder("group." + unverified).build();
            if (markUnverified) {
                user.data().add(unverifiedNode);
                if (hasVerified()) {
                    user.data().remove(Node.builder("group." + verified).build());
                }
            } else {
                user.data().remove(unverifiedNode);
                if (hasVerified()) {
                    user.data().add(Node.builder("group." + verified).build());
                }
            }
            api.getUserManager().saveUser(user).exceptionally(error -> {
                logger.warning("IV-Verify: не удалось сохранить группы для "
                        + user.getUsername() + ": " + error.getMessage());
                return null;
            });
        }).exceptionally(error -> {
            logger.warning("IV-Verify: не удалось загрузить пользователя " + uuid + ": " + error.getMessage());
            return null;
        });
    }

    private boolean hasVerified() {
        return verified != null && !verified.isBlank();
    }
}
