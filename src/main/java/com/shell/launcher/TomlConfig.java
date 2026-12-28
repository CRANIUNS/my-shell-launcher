package com.shell.launcher;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Minimal reader for port.toml configuration (port/ssh_port and public_key/ssh_pub).
 */
public record TomlConfig(Integer port, Path publicKeyPath) {

    public static final TomlConfig EMPTY = new TomlConfig(null, null);

    private static final Logger log = LoggerFactory.getLogger(TomlConfig.class);

    public static TomlConfig read(Path tomlPath) {
        if (tomlPath == null || !Files.isRegularFile(tomlPath)) {
            return EMPTY;
        }

        Integer port = null;
        Path publicKeyPath = null;
        Path baseDir = tomlPath.toAbsolutePath().getParent();

        try {
            for (String rawLine : Files.readAllLines(tomlPath)) {
                String line = rawLine.split("#", 2)[0].trim();
                if (line.isEmpty() || line.startsWith("[")) {
                    continue;
                }
                int eq = line.indexOf('=');
                if (eq <= 0) {
                    continue;
                }

                String key = line.substring(0, eq).trim();
                String val = unquote(line.substring(eq + 1).trim());

                if (port == null && ("port".equals(key) || "ssh_port".equals(key))) {
                    Integer parsed = parseValidPort(val);
                    if (parsed != null) {
                        port = parsed;
                    }
                } else if (publicKeyPath == null && ("public_key".equals(key) || "ssh_pub".equals(key)) && !val.isEmpty()) {
                    Path candidate = Path.of(val);
                    if (!candidate.isAbsolute() && baseDir != null) {
                        candidate = baseDir.resolve(candidate).normalize();
                    }
                    publicKeyPath = candidate;
                }
            }
        } catch (IOException e) {
            log.warn("Falha ao ler {}: {}", tomlPath, e.getMessage());
        }

        return new TomlConfig(port, publicKeyPath);
    }

    public static boolean isValidPort(int port) {
        return port > 0 && port <= 65535;
    }

    static Integer parseValidPort(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        try {
            int parsed = Integer.parseInt(value.trim());
            return isValidPort(parsed) ? parsed : null;
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static String unquote(String value) {
        if (value.length() >= 2) {
            char first = value.charAt(0);
            char last = value.charAt(value.length() - 1);
            if ((first == '"' && last == '"') || (first == '\'' && last == '\'')) {
                return value.substring(1, value.length() - 1);
            }
        }
        return value;
    }
}
