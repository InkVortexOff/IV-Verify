package com.inkvortex.ivverify;

import java.util.UUID;

public interface GroupSync {

    void unverified(UUID uuid);

    void verified(UUID uuid);
}
