package com.inkvortex.ivverify;

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.logging.Logger;

final class KeystoreFactory {

    private KeystoreFactory() {
    }

    static boolean ensure(File keystore, String password, String host, Logger logger) {
        if (keystore.isFile()) {
            return true;
        }
        if (password == null || password.isBlank()) {
            logger.warning("IV-Verify: " + keystore.getName() + " отсутствует, а server.tls.password пуст —"
                    + " HTTPS не поднят. Задай пароль и выполни /verify config reload.");
            return false;
        }
        String keytool = keytool();
        File parent = keystore.getParentFile();
        if (parent != null) {
            parent.mkdirs();
        }
        List<String> command = new ArrayList<>();
        command.add(keytool);
        command.add("-genkeypair");
        command.add("-alias");
        command.add("ivverify");
        command.add("-keyalg");
        command.add("RSA");
        command.add("-keysize");
        command.add("2048");
        command.add("-storetype");
        command.add("PKCS12");
        command.add("-keystore");
        command.add(keystore.getAbsolutePath());
        command.add("-storepass");
        command.add(password);
        command.add("-keypass");
        command.add(password);
        command.add("-validity");
        command.add("825");
        command.add("-dname");
        command.add("CN=" + host);
        command.add("-ext");
        command.add("SAN=" + (host.contains(":") || host.matches("^[0-9.]+$")
                ? "ip:" + host : "dns:" + host) + ",dns:localhost");
        StringBuilder output = new StringBuilder();
        try {
            Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    if (output.length() < 2000) {
                        output.append(line).append('\n');
                    }
                }
            }
            if (!process.waitFor(45, TimeUnit.SECONDS)) {
                process.destroyForcibly();
                logger.warning("IV-Verify: keytool не ответил за 45 секунд.");
                return false;
            }
            if (process.exitValue() != 0 || !keystore.isFile()) {
                logger.warning("IV-Verify: keytool не смог создать " + keystore.getName() + ": "
                        + output.toString().trim());
                return false;
            }
            logger.info("IV-Verify: создан самоподписанный " + keystore.getName() + " для " + host
                    + " (срок действия 825 дней).");
            return true;
        } catch (Exception exception) {
            logger.warning("IV-Verify: не удалось создать " + keystore.getName() + ": "
                    + exception.getMessage());
            return false;
        }
    }

    private static String keytool() {
        String home = System.getProperty("java.home");
        if (home != null) {
            File binary = new File(new File(home, "bin"), "keytool");
            if (binary.isFile()) {
                return binary.getAbsolutePath();
            }
            File windows = new File(new File(home, "bin"), "keytool.exe");
            if (windows.isFile()) {
                return windows.getAbsolutePath();
            }
        }
        return "keytool";
    }
}
