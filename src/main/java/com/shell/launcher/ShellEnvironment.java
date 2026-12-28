package com.shell.launcher;

import java.io.File;
import java.util.Map;

/**
 * Shared environment and executable lookup helpers for local and SSH shell sessions.
 */
final class ShellEnvironment {

    private ShellEnvironment() {
    }

    static void apply(Map<String, String> env, ShellInfo shell, String cwd) {
        env.putIfAbsent("TERM", "xterm-256color");
        env.put("SHELL", shell.path());

        String homeEnv = env.get("HOME");
        if (homeEnv == null || homeEnv.isBlank() || "?".equals(homeEnv) || !new File(homeEnv).isDirectory()) {
            if (cwd != null && new File(cwd).isDirectory()) {
                env.put("HOME", cwd);
            }
        }
    }

    static String workingDirectory() {
        String cwd = System.getProperty("user.dir", "/home/container");
        if (cwd != null && new File(cwd).isDirectory()) {
            return cwd;
        }
        return "/";
    }

    static String findOnPath(String name) {
        String pathEnv = System.getenv("PATH");
        if (pathEnv == null || pathEnv.isEmpty()) {
            return null;
        }
        for (String dir : pathEnv.split(File.pathSeparator)) {
            if (dir.isEmpty()) {
                continue;
            }
            File file = new File(dir, name);
            if (file.isFile() && file.canExecute()) {
                return file.getAbsolutePath();
            }
        }
        return null;
    }
}
