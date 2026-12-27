package com.inkvortex.ivverify;

final class BehaviorAnalyzer {

    enum Verdict {
        OK,
        TOO_SIMPLE,
        MALFORMED
    }

    static final class Report {
        final Verdict verdict;
        final int score;
        final int points;
        final int reversals;
        final int duration;
        final int distance;

        Report(Verdict verdict, int score, int points, int reversals, int duration, int distance) {
            this.verdict = verdict;
            this.score = score;
            this.points = points;
            this.reversals = reversals;
            this.duration = duration;
            this.distance = distance;
        }
    }

    Report assess(String gesture, int sliderX, int maxX, int minScore) {
        if (gesture == null || gesture.isBlank() || gesture.length() > 4096) {
            return new Report(Verdict.MALFORMED, 0, 0, 0, 0, 0);
        }
        String[] parts = gesture.split(",");
        if (parts.length < 2 || parts.length > 120) {
            return new Report(Verdict.MALFORMED, 0, parts.length, 0, 0, 0);
        }
        int count = parts.length;
        int[] times = new int[count];
        int[] xs = new int[count];
        for (int index = 0; index < count; index++) {
            String part = parts[index];
            int colon = part.indexOf(':');
            if (colon <= 0 || colon >= part.length() - 1) {
                return new Report(Verdict.MALFORMED, 0, count, 0, 0, 0);
            }
            try {
                times[index] = Integer.parseInt(part.substring(0, colon));
                xs[index] = Integer.parseInt(part.substring(colon + 1));
            } catch (NumberFormatException exception) {
                return new Report(Verdict.MALFORMED, 0, count, 0, 0, 0);
            }
            if (times[index] < 0 || times[index] > 60000 || xs[index] < 0 || xs[index] > maxX) {
                return new Report(Verdict.MALFORMED, 0, count, 0, 0, 0);
            }
            if (index > 0 && times[index] < times[index - 1]) {
                return new Report(Verdict.MALFORMED, 0, count, 0, 0, 0);
            }
        }

        int duration = times[count - 1] - times[0];
        if (times[0] > 250 || Math.abs(xs[count - 1] - sliderX) > 20) {
            return new Report(Verdict.MALFORMED, 0, count, 0, duration, 0);
        }

        int distance = Math.abs(xs[count - 1] - xs[0]);
        if (distance < 8) {
            return new Report(Verdict.MALFORMED, 0, count, 0, duration, distance);
        }

        int reversals = 0;
        int lastDirection = 0;
        double stepSum = 0;
        double stepSquareSum = 0;
        int stepCount = 0;
        int maxStep = 0;
        for (int index = 1; index < count; index++) {
            int delta = xs[index] - xs[index - 1];
            if (delta == 0) {
                continue;
            }
            int direction = Integer.signum(delta);
            if (lastDirection != 0 && direction != lastDirection) {
                reversals++;
            }
            lastDirection = direction;
            int step = Math.abs(delta);
            maxStep = Math.max(maxStep, step);
            stepSum += step;
            stepSquareSum += (double) step * step;
            stepCount++;
        }

        double stepMean = stepCount == 0 ? 0 : stepSum / stepCount;
        double stepVariation = stepMean <= 0 ? 0
                : Math.sqrt(Math.max(0, stepSquareSum / stepCount - stepMean * stepMean)) / stepMean;

        double intervalSum = 0;
        double intervalSquareSum = 0;
        int intervalCount = 0;
        for (int index = 1; index < count; index++) {
            int gap = times[index] - times[index - 1];
            if (gap <= 0) {
                continue;
            }
            intervalSum += gap;
            intervalSquareSum += (double) gap * gap;
            intervalCount++;
        }
        double intervalMean = intervalCount == 0 ? 0 : intervalSum / intervalCount;
        double intervalVariation = intervalMean <= 0 ? 0
                : Math.sqrt(Math.max(0, intervalSquareSum / intervalCount - intervalMean * intervalMean))
                / intervalMean;

        int score = 0;
        if (count >= 8) {
            score++;
        }
        if (duration >= 600) {
            score++;
        }
        if (reversals >= 2) {
            score += 2;
        } else if (reversals == 1) {
            score++;
        }
        if (stepVariation >= 0.35) {
            score++;
        }
        if (intervalVariation >= 0.20) {
            score++;
        }
        if (stepVariation >= 0.10 && maxStep <= Math.max(8, distance * 0.45)) {
            score++;
        }

        Verdict verdict = score >= minScore ? Verdict.OK : Verdict.TOO_SIMPLE;
        return new Report(verdict, score, count, reversals, duration, distance);
    }
}
