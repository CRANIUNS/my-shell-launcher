package com.shell.launcher;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;

/**
 * Detects available Unix shells (zsh, bash, ash, dash, sh, and entries in /etc/shells).
 */
public class ShellDetector {

    private static final Logger log = LoggerFactory.getLogger(ShellDetector.class);

    private static final List<String> DEFAULT_SHELL_NAMES = List.of("zsh", "bash", "ash", "dash", "sh");

    private static final List<String> DEFAULT_SEARCH_DIRS = List.of(
            "/bin",
            "/usr/bin",
            "/usr/local/bin",
            "/sbin",
            "/usr/sbin"
    );

    private static final Path DEFAULT_ETC_SHELLS = Path.of("/etc/shells");

    private final List<String> shellNames;
    private final List<String> searchDirs;
    private final String pathEnv;
    private final Path etcShellsPath;

    public ShellDetector() {
        this(DEFAULT_SHELL_NAMES, DEFAULT_SEARCH_DIRS, System.getenv("PATH"), DEFAULT_ETC_SHELLS);
    }

    public ShellDetector(List<String> shellNames, List<String> searchDirs, String pathEnv, Path etcShellsPath) {
        this.shellNames = List.copyOf(shellNames);
        this.searchDirs = List.copyOf(searchDirs);
        this.pathEnv = pathEnv;
        this.etcShellsPath = etcShellsPath;
    }

    /**
     * Lists all known shells and any additional executables found in /etc/shells.
     */
    public List<ShellInfo> listAll() {
        List<ShellInfo> shells = new ArrayList<>();
        Set<String> seenNames = new LinkedHashSet<>();

        for (String name : shellNames) {
            seenNames.add(name);
            String path = findShellPath(name);
            shells.add(new ShellInfo(name, path != null ? path : "not found", path != null));
        }

        for (String etcPath : readEtcShells()) {
            File file = new File(etcPath);
            String baseName = file.getName().toLowerCase(Locale.ROOT);
            if (!seenNames.contains(baseName) && isExecutableFile(file)) {
                seenNames.add(baseName);
                shells.add(new ShellInfo(baseName, file.getAbsolutePath(), true));
            }
        }

        return shells;
    }

    /**
     * Detects the highest-priority available shell.
     */
    public Optional<ShellInfo> detect() {
        for (String name : shellNames) {
            String path = findShellPath(name);
            if (path != null) {
                log.debug("Detected shell: {} at {}", name, path);
                return Optional.of(new ShellInfo(name, path, true));
            }
        }

        for (String etcPath : readEtcShells()) {
            File file = new File(etcPath);
            if (isExecutableFile(file)) {
                String name = file.getName().toLowerCase(Locale.ROOT);
                log.debug("Detected fallback shell from {}: {} at {}", etcShellsPath, name, etcPath);
                return Optional.of(new ShellInfo(name, file.getAbsolutePath(), true));
            }
        }

        log.warn("No supported shell found ({})", String.join(", ", shellNames));
        return Optional.empty();
    }

    /**
     * Finds a shell by name (e.g., "bash") or by explicit executable path (e.g., "/bin/bash").
     */
    public Optional<ShellInfo> findByName(String nameOrPath) {
        if (nameOrPath == null) {
            return Optional.empty();
        }
        String trimmed = nameOrPath.trim();
        if (trimmed.isEmpty()) {
            return Optional.empty();
        }

        if (trimmed.contains("/") || trimmed.contains(File.separator)) {
            File file = new File(trimmed);
            if (isExecutableFile(file)) {
                String name = file.getName().toLowerCase(Locale.ROOT);
                return Optional.of(new ShellInfo(name, file.getAbsolutePath(), true));
            }
            return Optional.empty();
        }

        String normalized = trimmed.toLowerCase(Locale.ROOT);
        if (!isSafeShellName(normalized)) {
            return Optional.empty();
        }

        String path = findShellPath(normalized);
        if (path != null) {
            return Optional.of(new ShellInfo(normalized, path, true));
        }
        return Optional.empty();
    }

    private String findShellPath(String name) {
        if (!isSafeShellName(name)) {
            return null;
        }

        for (String dir : searchDirs) {
            File file = new File(dir, name);
            if (isExecutableFile(file)) {
                return file.getAbsolutePath();
            }
        }

        if (pathEnv != null && !pathEnv.isEmpty()) {
            for (String dir : pathEnv.split(File.pathSeparator)) {
                if (dir.isEmpty()) {
                    continue;
                }
                File file = new File(dir, name);
                if (isExecutableFile(file)) {
                    return file.getAbsolutePath();
                }
            }
        }

        for (String etcPath : readEtcShells()) {
            File file = new File(etcPath);
            if (file.getName().equals(name) && isExecutableFile(file)) {
                return file.getAbsolutePath();
            }
        }

        return null;
    }

    private List<String> readEtcShells() {
        if (etcShellsPath == null || !Files.isRegularFile(etcShellsPath) || !Files.isReadable(etcShellsPath)) {
            return List.of();
        }

        List<String> entries = new ArrayList<>();
        try {
            for (String rawLine : Files.readAllLines(etcShellsPath)) {
                String line = rawLine.trim();
                if (!line.isEmpty() && !line.startsWith("#")) {
                    entries.add(line);
                }
            }
        } catch (IOException e) {
            log.debug("Could not read {}: {}", etcShellsPath, e.getMessage());
        }
        return entries;
    }

    private static boolean isExecutableFile(File file) {
        return file.isFile() && file.canExecute();
    }

    private static boolean isSafeShellName(String name) {
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            boolean valid = (c >= 'a' && c <= 'z')
                    || (c >= '0' && c <= '9')
                    || c == '-' || c == '_' || c == '.';
            if (!valid) {
                return false;
            }
        }
        return !name.isEmpty();
    }
}
