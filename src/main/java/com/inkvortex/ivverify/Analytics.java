package com.inkvortex.ivverify;

import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

final class Analytics {

    enum Stage {
        LINK_SENT,
        PUZZLE_SHOWN,
        SOLVED,
        FAILED
    }

    static final class Event {
        final long at;
        final String ip;
        final String player;
        final String reason;
        final Stage stage;
        final Integer puzzleVariant;
        final Integer attempt;
        final Integer sliderX;
        final boolean solved;

        Event(long at, String ip, String player, Stage stage, String reason,
              Integer puzzleVariant, Integer attempt, Integer sliderX, boolean solved) {
            this.at = at;
            this.ip = ip;
            this.player = player;
            this.reason = reason;
            this.stage = stage;
            this.puzzleVariant = puzzleVariant;
            this.attempt = attempt;
            this.sliderX = sliderX;
            this.solved = solved;
        }
    }

    static final class Count {
        final String key;
        final long count;

        Count(String key, long count) {
            this.key = key;
            this.count = count;
        }
    }

    private static final int MAX_EVENTS = 4000;
    private static final int SLOT_MS = 15 * 60 * 1000;

    private final Deque<Event> events = new ArrayDeque<>();
    private final Map<String, Long> variantShown = new ConcurrentHashMap<>();
    private final Map<String, Long> variantSolved = new ConcurrentHashMap<>();
    private final Map<String, Long> reasonCount = new ConcurrentHashMap<>();
    private final Map<Integer, long[]> heatmap = new ConcurrentHashMap<>();
    private final Map<String, long[]> sweetSlots = new ConcurrentHashMap<>();

    synchronized void linkSent(Event event) {
        push(event);
    }

    synchronized void solved(Event event) {
        if (event.puzzleVariant != null) {
            String key = variantKey(event.puzzleVariant);
            variantSolved.merge(key, 1L, Long::sum);
        }
        if (event.sliderX != null && event.puzzleVariant != null) {
            int slot = event.sliderX / 25;
            if (slot >= 0 && slot < 40) {
                long[] counts = heatmap.computeIfAbsent(event.puzzleVariant,
                        key -> new long[40]);
                counts[slot]++;
            }
        }
        push(event);
    }

    synchronized void failed(Event event, String reason) {
        if (event.puzzleVariant != null) {
            String key = variantKey(event.puzzleVariant);
            variantShown.merge(key, 1L, Long::sum);
        }
        if (reason != null && !reason.isBlank()) {
            reasonCount.merge(reason, 1L, Long::sum);
        }
        if (event.sliderX != null && event.puzzleVariant != null) {
            int slot = event.sliderX / 25;
            if (slot >= 0 && slot < 40) {
                long[] counts = heatmap.computeIfAbsent(event.puzzleVariant,
                        key -> new long[40]);
                counts[slot]++;
            }
        }
        push(event);
    }

    void recordPuzzleShown(String variantKey) {
        variantShown.merge(variantKey, 1L, Long::sum);
    }

    private void push(Event event) {
        events.addLast(event);
        if (events.size() > MAX_EVENTS) {
            events.removeFirst();
        }
    }

    private static String variantKey(int variant) {
        return "variant:" + variant;
    }

    long totalSolved() {
        long sum = 0;
        for (long value : variantSolved.values()) {
            sum += value;
        }
        return sum;
    }

    long totalShown() {
        long sum = 0;
        for (long value : variantShown.values()) {
            sum += value;
        }
        return sum;
    }

    List<Count> variantStats() {
        Map<String, Long> merged = new LinkedHashMap<>();
        List<String> keys = new ArrayList<>(variantShown.keySet());
        keys.addAll(variantSolved.keySet());
        for (String key : keys) {
            if (!merged.containsKey(key)) {
                merged.put(key, variantShown.getOrDefault(key, 0L));
            }
        }
        List<Count> result = new ArrayList<>();
        for (Map.Entry<String, Long> entry : merged.entrySet()) {
            long shown = entry.getValue();
            long solved = variantSolved.getOrDefault(entry.getKey(), 0L);
            result.add(new Count(entry.getKey(), shown));
            result.add(new Count(entry.getKey() + ":solved", solved));
        }
        return result;
    }

    List<Count> reasonStats() {
        List<Count> result = new ArrayList<>();
        for (Map.Entry<String, Long> entry : reasonCount.entrySet()) {
            result.add(new Count(entry.getKey(), entry.getValue()));
        }
        return result;
    }

    List<Count> funnel() {
        long links = 0;
        long puzzle = 0;
        long solved = 0;
        long failed = 0;
        synchronized (events) {
            for (Event event : events) {
                switch (event.stage) {
                    case LINK_SENT -> links++;
                    case PUZZLE_SHOWN -> puzzle++;
                    case SOLVED -> solved++;
                    case FAILED -> failed++;
                }
            }
        }
        List<Count> result = new ArrayList<>();
        result.add(new Count("links", links));
        result.add(new Count("puzzle", puzzle));
        result.add(new Count("solved", solved));
        result.add(new Count("failed", failed));
        return result;
    }

    List<Count> sweetSlots() {
        List<Count> result = new ArrayList<>();
        for (Map.Entry<String, long[]> entry : sweetSlots.entrySet()) {
            long[] counts = entry.getValue();
            for (int slot = 0; slot < counts.length; slot++) {
                if (counts[slot] > 0) {
                    result.add(new Count(entry.getKey() + ":slot" + slot, counts[slot]));
                }
            }
        }
        return result;
    }

    List<Count> heatmapRows() {
        List<Count> result = new ArrayList<>();
        for (Map.Entry<Integer, long[]> entry : heatmap.entrySet()) {
            long[] counts = entry.getValue();
            for (int slot = 0; slot < counts.length; slot++) {
                if (counts[slot] > 0) {
                    result.add(new Count("v" + entry.getKey() + ":s" + slot, counts[slot]));
                }
            }
        }
        return result;
    }

    void recordSweetHit(String key, int slot) {
        long[] counts = sweetSlots.computeIfAbsent(key, k -> new long[40]);
        if (slot >= 0 && slot < 40) {
            counts[slot]++;
        }
    }

    synchronized List<Event> snapshot() {
        return List.copyOf(events);
    }
}