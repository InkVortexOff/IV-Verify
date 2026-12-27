package com.inkvortex.ivverify;

import javax.imageio.ImageIO;
import java.awt.AlphaComposite;
import java.awt.BasicStroke;
import java.awt.Color;
import java.awt.GradientPaint;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.geom.Ellipse2D;
import java.awt.geom.Path2D;
import java.awt.image.BufferedImage;
import java.awt.image.RescaleOp;
import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ThreadLocalRandom;
import java.util.logging.Logger;

final class PuzzleService {

    static final int WIDTH = 640;
    static final int HEIGHT = 360;
    static final int PIECE = 80;
    static final int TAB = 14;
    static final int MARGIN = 16;
    static final int DECOY_SIZE = 64;
    private static final int CACHE_LIMIT = 24;

    private final Logger logger;
    private final List<String> names;
    private final Map<Integer, BufferedImage> cache = Collections.synchronizedMap(
            new LinkedHashMap<>(CACHE_LIMIT * 2, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<Integer, BufferedImage> eldest) {
                    return size() > CACHE_LIMIT;
                }
            });

    PuzzleService(Logger logger) {
        this.logger = logger;
        this.names = loadIndex();
        logger.info("IV-Verify: фото для пазла — " + names.size());
    }

    Puzzle newPuzzle() {
        int variant = ThreadLocalRandom.current().nextInt(Math.max(1, names.size()));
        int tabSide = ThreadLocalRandom.current().nextBoolean() ? 1 : -1;
        int maxX = WIDTH - PIECE - TAB;
        int minX = PIECE + TAB + MARGIN * 2;
        int targetX = minX + ThreadLocalRandom.current().nextInt(Math.max(1, maxX - minX - MARGIN));
        int targetY = MARGIN + ThreadLocalRandom.current().nextInt(Math.max(1, HEIGHT - PIECE - MARGIN * 2));
        int decoyX = -1;
        int decoyY = -1;
        for (int attempt = 0; attempt < 24; attempt++) {
            int x = 130 + ThreadLocalRandom.current().nextInt(Math.max(1, WIDTH - DECOY_SIZE - 130 - 24));
            int y = 18 + ThreadLocalRandom.current().nextInt(Math.max(1, HEIGHT - DECOY_SIZE - 36));
            if (!overlaps(x, y, targetX, targetY)) {
                decoyX = x;
                decoyY = y;
                break;
            }
        }
        double gamma = 0.93 + ThreadLocalRandom.current().nextDouble() * 0.14;
        int jitterX = ThreadLocalRandom.current().nextInt(-2, 3);
        int jitterY = ThreadLocalRandom.current().nextInt(-2, 3);
        return new Puzzle(variant, tabSide, targetX, targetY, decoyX, decoyY, gamma, jitterX, jitterY);
    }

    private static boolean overlaps(int x, int y, int targetX, int targetY) {
        return x < targetX + PIECE + TAB + 18
                && x + DECOY_SIZE + 18 > targetX
                && y < targetY + PIECE + 18
                && y + DECOY_SIZE + 18 > targetY;
    }

    private BufferedImage photo(int variant) {
        BufferedImage cached = cache.get(variant);
        if (cached != null) {
            return cached;
        }
        BufferedImage loaded = loadBase(names.get(variant), logger);
        BufferedImage image = loaded == null ? fallback() : loaded;
        cache.put(variant, image);
        return image;
    }

    final class Puzzle {

        final int width = WIDTH;
        final int height = HEIGHT;
        final int targetX;
        final int targetY;
        final int pieceWidth = PIECE + TAB;
        final int pieceHeight = PIECE;
        final int maxX = WIDTH - PIECE - TAB;
        final int tabSide;
        final int decoyX;
        final int decoyY;

        private final int variant;

        Integer variant() {
            return variant;
        }
        private final float gamma;
        private final int jitterX;
        private final int jitterY;
        private BufferedImage photo;
        private byte[] background;
        private byte[] piece;

        Puzzle(int variant, int tabSide, int targetX, int targetY, int decoyX, int decoyY,
               double gamma, int jitterX, int jitterY) {
            this.variant = variant;
            this.tabSide = tabSide;
            this.targetX = targetX;
            this.targetY = targetY;
            this.decoyX = decoyX;
            this.decoyY = decoyY;
            this.gamma = (float) gamma;
            this.jitterX = jitterX;
            this.jitterY = jitterY;
        }

        synchronized byte[] background() {
            if (background == null) {
                background = renderBackground();
            }
            return background;
        }

        synchronized byte[] piece() {
            if (piece == null) {
                piece = renderPiece();
            }
            return piece;
        }

        private synchronized BufferedImage photo() {
            if (photo == null) {
                photo = PuzzleService.this.photo(variant);
            }
            return photo;
        }

        private byte[] renderBackground() {
            BufferedImage image = new BufferedImage(width, height, BufferedImage.TYPE_INT_RGB);
            Graphics2D graphics = image.createGraphics();
            hints(graphics);
            graphics.drawImage(photo(), 0, 0, width, height, null);
            if (decoyX >= 0) {
                Ellipse2D decoy = new Ellipse2D.Double(decoyX, decoyY, DECOY_SIZE, DECOY_SIZE);
                graphics.setColor(new Color(0, 0, 0, 125));
                graphics.fill(decoy);
                graphics.setColor(new Color(0, 0, 0, 90));
                graphics.setStroke(new BasicStroke(4f));
                graphics.draw(decoy);
                graphics.setColor(new Color(255, 90, 54, 130));
                graphics.setStroke(new BasicStroke(1.2f, BasicStroke.CAP_ROUND,
                        BasicStroke.JOIN_ROUND, 1f, new float[]{5f, 5f}, 0f));
                graphics.draw(decoy);
            }
            Path2D hole = shape(targetX, targetY, tabSide);
            graphics.setColor(new Color(0, 0, 0, 150));
            graphics.fill(hole);
            graphics.setColor(new Color(0, 0, 0, 110));
            graphics.setStroke(new BasicStroke(4f));
            graphics.draw(hole);
            graphics.setColor(new Color(255, 255, 255, 90));
            graphics.setStroke(new BasicStroke(1.2f));
            graphics.draw(hole);
            graphics.dispose();
            return jpeg(image);
        }

        private byte[] renderPiece() {
            BufferedImage image = new BufferedImage(pieceWidth, pieceHeight, BufferedImage.TYPE_INT_ARGB);
            Graphics2D graphics = image.createGraphics();
            hints(graphics);
            Path2D shape = shape(0, 0, tabSide);
            graphics.setColor(new Color(0, 0, 0, 120));
            graphics.translate(2, 3);
            graphics.fill(shape);
            graphics.translate(-2, -3);
            graphics.setClip(shape);
            graphics.drawImage(photo(), -targetX + jitterX, -targetY + jitterY, null);
            graphics.setClip(null);
            graphics.dispose();
            BufferedImage shaded = new RescaleOp(
                    new float[]{gamma, gamma, gamma, 1f},
                    new float[]{0f, 0f, 0f, 0f}, null).filter(image, null);
            Graphics2D outline = shaded.createGraphics();
            hints(outline);
            outline.setColor(new Color(255, 255, 255, 170));
            outline.setStroke(new BasicStroke(1f));
            outline.draw(shape);
            outline.dispose();
            return png(shaded);
        }
    }

    private static Path2D shape(double x, double y, int tabSide) {
        Path2D path = new Path2D.Double();
        if (tabSide > 0) {
            path.moveTo(x, y);
            path.lineTo(x + PIECE, y);
            path.lineTo(x + PIECE, y + PIECE * 0.34);
            path.quadTo(x + PIECE + TAB * 2.0, y + PIECE * 0.5, x + PIECE, y + PIECE * 0.66);
            path.lineTo(x + PIECE, y + PIECE);
            path.lineTo(x, y + PIECE);
        } else {
            path.moveTo(x + TAB, y);
            path.lineTo(x + TAB + PIECE, y);
            path.lineTo(x + TAB + PIECE, y + PIECE);
            path.lineTo(x + TAB, y + PIECE);
            path.lineTo(x + TAB, y + PIECE * 0.66);
            path.quadTo(x - TAB, y + PIECE * 0.5, x + TAB, y + PIECE * 0.34);
        }
        path.closePath();
        return path;
    }

    private static void hints(Graphics2D graphics) {
        graphics.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        graphics.setRenderingHint(RenderingHints.KEY_RENDERING, RenderingHints.VALUE_RENDER_QUALITY);
        graphics.setRenderingHint(RenderingHints.KEY_INTERPOLATION, RenderingHints.VALUE_INTERPOLATION_BICUBIC);
        graphics.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE);
    }

    private static byte[] png(BufferedImage image) {
        try (ByteArrayOutputStream output = new ByteArrayOutputStream()) {
            ImageIO.write(image, "png", output);
            return output.toByteArray();
        } catch (IOException exception) {
            throw new IllegalStateException(exception);
        }
    }

    private static byte[] jpeg(BufferedImage image) {
        try (ByteArrayOutputStream output = new ByteArrayOutputStream()) {
            ImageIO.write(image, "jpg", output);
            return output.toByteArray();
        } catch (IOException exception) {
            throw new IllegalStateException(exception);
        }
    }

    private static List<String> loadIndex() {
        try (InputStream input = PuzzleService.class.getClassLoader()
                .getResourceAsStream("web/puzzles/index.txt")) {
            if (input != null) {
                List<String> names = new BufferedReader(new InputStreamReader(input, StandardCharsets.UTF_8))
                        .lines()
                        .map(String::trim)
                        .filter(line -> !line.isEmpty())
                        .toList();
                if (!names.isEmpty()) {
                    return names;
                }
            }
        } catch (IOException ignored) {
        }
        return List.of("base-01.jpg", "base-02.jpg", "base-03.jpg", "base-04.jpg", "base-05.jpg");
    }

    private static BufferedImage loadBase(String name, Logger logger) {
        String path = "web/puzzles/" + name;
        try (InputStream input = PuzzleService.class.getClassLoader().getResourceAsStream(path)) {
            if (input != null) {
                BufferedImage image = ImageIO.read(input);
                if (image != null) {
                    return image;
                }
            }
        } catch (IOException exception) {
            logger.warning("IV-Verify: не удалось прочитать " + path + ": " + exception.getMessage());
        }
        logger.warning("IV-Verify: не найдено " + path);
        return null;
    }

    private static BufferedImage fallback() {
        BufferedImage image = new BufferedImage(WIDTH, HEIGHT, BufferedImage.TYPE_INT_RGB);
        Graphics2D graphics = image.createGraphics();
        hints(graphics);
        graphics.setPaint(new GradientPaint(0, 0, new Color(194, 119, 84), 0, HEIGHT, new Color(39, 54, 68)));
        graphics.fillRect(0, 0, WIDTH, HEIGHT);
        Path2D ridge = new Path2D.Double();
        ridge.moveTo(0, 250);
        ridge.lineTo(90, 150);
        ridge.lineTo(170, 205);
        ridge.lineTo(260, 110);
        ridge.lineTo(360, 200);
        ridge.lineTo(470, 135);
        ridge.lineTo(560, 215);
        ridge.lineTo(640, 170);
        ridge.lineTo(640, 360);
        ridge.lineTo(0, 360);
        ridge.closePath();
        graphics.setColor(new Color(28, 39, 48));
        graphics.fill(ridge);
        graphics.setColor(new Color(236, 231, 220, 45));
        graphics.fillRect(0, 265, WIDTH, 95);
        graphics.dispose();
        return image;
    }
}
