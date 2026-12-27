import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.LineNumberNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Random;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;

public final class Shield implements Opcodes {

    private static final byte KEY = (byte) 0x5B;
    private static final byte KEY2 = (byte) 0x7C;
    private static final int NUMBER_KEY = 0x1F3A5;
    private static final long LONG_KEY = 0x2D5B_1F3AL;
    private static final Random RANDOM = new SecureRandom();

    private Shield() {
    }

    public static void main(String[] args) throws Exception {
        Path input = Paths.get(args[0]);
        Path output = Paths.get(args[1]);
        int classes = 0;
        int strings = 0;
        int numbers = 0;
        boolean hookPacked = false;
        try (ZipInputStream in = new ZipInputStream(new BufferedInputStream(Files.newInputStream(input)));
             ZipOutputStream out = new ZipOutputStream(new BufferedOutputStream(Files.newOutputStream(output)))) {
            ZipEntry entry;
            while ((entry = in.getNextEntry()) != null) {
                byte[] data = in.readAllBytes();
                if (entry.getName().equals("com/inkvortex/ivverify/LuckPermsHook.class")) {
                    ZipEntry payload = new ZipEntry("hook.bin");
                    payload.setTime(entry.getTime());
                    out.putNextEntry(payload);
                    out.write(xor(data));
                    out.closeEntry();
                    hookPacked = true;
                    continue;
                }
                if (entry.getName().endsWith(".class") && transformable(entry.getName())) {
                    byte[] before = data;
                    data = transform(data);
                    classes++;
                    strings += lastCounts[0];
                    numbers += lastCounts[1];
                    if (java.util.Arrays.equals(before, data)) {
                        System.out.println("shield: WARN no change " + entry.getName());
                    }
                    if ("com/inkvortex/ivverify/IVVerifyPlugin.class".equals(entry.getName())
                            || "com/a/e.class".equals(entry.getName())) {
                        System.out.println("shield: " + entry.getName() + " strings="
                                + lastCounts[0] + " numbers=" + lastCounts[1]
                                + " bytes=" + before.length + "->" + data.length);
                    }
                }
                ZipEntry copy = new ZipEntry(entry.getName());
                copy.setTime(entry.getTime());
                out.putNextEntry(copy);
                out.write(data);
                out.closeEntry();
            }
        }
        System.out.println("shield: classes=" + classes + ", strings=" + strings
                + ", numbers=" + numbers + ", hook packed=" + hookPacked);
    }

    private static boolean transformable(String name) {
        return (name.startsWith("com/inkvortex/ivverify/") || name.startsWith("com/a/"))
                && !name.contains("/libs/")
                && !name.equals("com/inkvortex/ivverify/St.class")
                && !name.equals("com/a/St.class");
    }

    private static int[] lastCounts = new int[2];

    private static byte[] transform(byte[] data) {
        ClassReader reader = new ClassReader(data);
        ClassNode node = new ClassNode();
        reader.accept(node, 0);
        int strings = 0;
        int numbers = 0;
        for (MethodNode method : node.methods) {
            if (method.instructions == null || method.instructions.size() == 0) {
                continue;
            }
            int detected = 0;
            for (AbstractInsnNode insn : method.instructions) {
                if (insn instanceof LdcInsnNode ldc && ldc.cst instanceof String) {
                    detected++;
                }
            }
            if (detected > 0 && node.name.contains("IVVerifyPlugin")) {
                System.out.println("shield: method " + method.name + " has " + detected + " ldc strings");
            }
            int[] encrypted = encryptStrings(method.instructions);
            strings += encrypted[0];
            numbers += encrypted[1];
            obfuscateNumbers(method.instructions);
            numbers += obfuscateNumbers2(method.instructions);
            if (method.name.equals("<init>") || method.name.equals("<clinit>")) {
                continue;
            }
            insertFlow(method.instructions);
            insertJunk(method.instructions);
        }
        shuffleMethods(node);
        ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS) {
            @Override
            protected String getCommonSuperClass(String type1, String type2) {
                return "java/lang/Object";
            }
        };
        node.accept(writer);
        lastCounts[0] = strings;
        lastCounts[1] = numbers;
        return writer.toByteArray();
    }

    private static int[] encryptStrings(InsnList instructions) {
        int strings = 0;
        int numbers = 0;
        for (AbstractInsnNode insn : instructions.toArray()) {
            if (!(insn instanceof LdcInsnNode ldc) || !(ldc.cst instanceof String value)) {
                continue;
            }
            if (value.length() < 3 || value.indexOf('\0') >= 0) {
                continue;
            }
            InsnList replacement = new InsnList();
            String encoded = encode(value);
            String decoded = new String(xorBytes(Base64.getDecoder().decode(encoded)), StandardCharsets.UTF_8);
            if (!decoded.equals(value)) {
                continue;
            }
            
            if (RANDOM.nextBoolean()) {
                replacement.add(new LdcInsnNode(encoded));
                replacement.add(new MethodInsnNode(INVOKESTATIC, "com/inkvortex/ivverify/St", "s",
                        "(Ljava/lang/String;)Ljava/lang/String;", false));
            } else {
                replacement.add(new LdcInsnNode(encode2(value)));
                replacement.add(new MethodInsnNode(INVOKESTATIC, "com/inkvortex/ivverify/St", "s2",
                        "(Ljava/lang/String;)Ljava/lang/String;", false));
            }
            instructions.insert(insn, replacement);
            instructions.remove(insn);
            strings++;
        }
        return new int[]{strings, numbers};
    }

    private static void obfuscateNumbers(InsnList instructions) {
        for (AbstractInsnNode insn : instructions.toArray()) {
            if (insn instanceof IntInsnNode bipush && bipush.getOpcode() == BIPUSH) {
                int value = bipush.operand;
                InsnList replacement = new InsnList();
                replacement.add(new LdcInsnNode(value ^ NUMBER_KEY));
                replacement.add(new LdcInsnNode(NUMBER_KEY));
                replacement.add(new InsnNode(IXOR));
                instructions.insert(insn, replacement);
                instructions.remove(insn);
            } else if (insn instanceof LdcInsnNode ldc && ldc.cst instanceof Integer value) {
                InsnList replacement = new InsnList();
                replacement.add(new LdcInsnNode(value ^ NUMBER_KEY));
                replacement.add(new LdcInsnNode(NUMBER_KEY));
                replacement.add(new InsnNode(IXOR));
                instructions.insert(insn, replacement);
                instructions.remove(insn);
            }
        }
    }

    private static int obfuscateNumbers2(InsnList instructions) {
        int count = 0;
        for (AbstractInsnNode insn : instructions.toArray()) {
            if (!(insn instanceof LdcInsnNode ldc) || !(ldc.cst instanceof Long value)) {
                continue;
            }
            InsnList replacement = new InsnList();
            replacement.add(new LdcInsnNode(value ^ LONG_KEY));
            replacement.add(new LdcInsnNode(LONG_KEY));
            replacement.add(new InsnNode(LXOR));
            instructions.insert(insn, replacement);
            instructions.remove(insn);
            count++;
        }
        return count;
    }

    private static void insertFlow(InsnList instructions) {
        LabelNode real = new LabelNode();
        InsnList preamble = new InsnList();
        preamble.add(new MethodInsnNode(INVOKESTATIC, "java/lang/System", "nanoTime", "()J", false));
        preamble.add(new InsnNode(LCONST_0));
        preamble.add(new InsnNode(LCMP));
        preamble.add(new JumpInsnNode(IFNE, real));
        preamble.add(new InsnNode(ACONST_NULL));
        preamble.add(new InsnNode(ATHROW));
        preamble.add(real);
        instructions.insert(preamble);
    }

    private static void insertJunk(InsnList instructions) {
        LabelNode dead = new LabelNode();
        InsnList junk = new InsnList();
        junk.add(new MethodInsnNode(INVOKESTATIC, "java/lang/System", "nanoTime", "()J", false));
        junk.add(new InsnNode(LCONST_0));
        junk.add(new InsnNode(LCMP));
        junk.add(new JumpInsnNode(IFNE, dead));
        junk.add(new IntInsnNode(BIPUSH, 42));
        junk.add(new InsnNode(ATHROW));
        junk.add(dead);
        instructions.insert(junk);
    }

    private static void shuffleMethods(ClassNode node) {
        List<MethodNode> methods = new ArrayList<>(node.methods);
        Collections.shuffle(methods, RANDOM);
        node.methods.clear();
        node.methods.addAll(methods);
    }

    private static byte[] xor(byte[] data) {
        byte[] copy = data.clone();
        for (int index = 0; index < copy.length; index++) {
            copy[index] ^= KEY;
        }
        return copy;
    }

    private static byte[] xorBytes(byte[] data) {
        byte[] copy = data.clone();
        for (int index = 0; index < copy.length; index++) {
            copy[index] ^= KEY;
        }
        return copy;
    }

    private static String encode(String value) {
        byte[] data = value.getBytes(StandardCharsets.UTF_8);
        for (int index = 0; index < data.length; index++) {
            data[index] ^= KEY;
        }
        return Base64.getEncoder().encodeToString(data);
    }

    private static String encode2(String value) {
        byte[] data = value.getBytes(StandardCharsets.UTF_8);
        for (int index = 0; index < data.length; index++) {
            data[index] ^= KEY2;
            data[index] = (byte) (data[index] + 0x11);
        }
        return Base64.getEncoder().encodeToString(data);
    }
}