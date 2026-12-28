package com.shell.launcher;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;

/**
 * Executes detected shells interactively or in command mode, supporting both TTY and pipe-based containers (Pterodactyl).
 */
public class ShellExecutor {

    public enum ExecutionMode {
        AUTO,
        INHERIT,
        PIPES,
        PTY
    }

    private static final Logger log = LoggerFactory.getLogger(ShellExecutor.class);

    public int openInteractive(ShellInfo shell) throws IOException {
        return openInteractive(shell, ExecutionMode.AUTO);
    }

    public int openInteractive(ShellInfo shell, ExecutionMode mode) throws IOException {
        ExecutionMode effective = resolveMode(mode);
        return switch (effective) {
            case INHERIT -> runWithInheritIO(buildInteractiveCommand(shell, false), shell);
            case PIPES -> runWithPipes(buildInteractiveCommand(shell, true), shell);
            case PTY -> runWithPtyFallback(shell);
            case AUTO -> throw new IllegalStateException("Unexpected AUTO mode after resolution");
        };
    }

    public int openInteractiveWithPipes(ShellInfo shell) throws IOException {
        return runWithPipes(buildInteractiveCommand(shell, true), shell);
    }

    public int executeCommand(ShellInfo shell, String command, ExecutionMode mode) throws IOException {
        List<String> cmd = List.of(shell.path(), "-c", command);
        ExecutionMode effective = resolveMode(mode);
        if (effective == ExecutionMode.INHERIT) {
            return runWithInheritIO(cmd, shell);
        }
        return runWithPipes(cmd, shell);
    }

    public ExecutionMode resolveMode(ExecutionMode mode) {
        if (mode != null && mode != ExecutionMode.AUTO) {
            return mode;
        }
        return hasInteractiveConsole() ? ExecutionMode.INHERIT : ExecutionMode.PIPES;
    }

    boolean hasInteractiveConsole() {
        return System.console() != null;
    }

    public List<String> buildInteractiveCommand(ShellInfo shell, boolean pipeMode) {
        String name = shell.name() != null ? shell.name().toLowerCase(Locale.ROOT) : "";
        if (pipeMode && "zsh".equals(name)) {
            // Avoid ZLE (/dev/tty hang) and prompt_sp (% line padding) when running over pipes
            return List.of(shell.path(), "-o", "NO_ZLE", "-o", "NO_PROMPT_SP", "-i");
        }
        return List.of(shell.path(), "-i");
    }

    private int runWithPtyFallback(ShellInfo shell) throws IOException {
        String python3 = ShellEnvironment.findOnPath("python3");
        if (python3 != null) {
            log.info("Opening interactive shell via PTY (python3): {} ({})", shell.name(), shell.path());
            List<String> cmd = new ArrayList<>();
            cmd.add(python3);
            cmd.add("-c");
            cmd.add("import os,pty,sys; s=pty.spawn(sys.argv[1:]); sys.exit(os.waitstatus_to_exitcode(s) if hasattr(os,'waitstatus_to_exitcode') else (s >> 8))");
            cmd.addAll(buildInteractiveCommand(shell, false));
            return runWithPipes(cmd, shell);
        }

        log.warn("python3 unavailable for --pty; falling back to pipes mode");
        return runWithPipes(buildInteractiveCommand(shell, true), shell);
    }

    private int runWithInheritIO(List<String> command, ShellInfo shell) throws IOException {
        log.debug("Running shell process (inheritIO): {} ({})", shell.name(), shell.path());

        ProcessBuilder pb = new ProcessBuilder(command);
        pb.inheritIO();
        configureEnvironment(pb, shell);

        Process process = pb.start();
        return awaitProcess(process, null);
    }

    private int runWithPipes(List<String> command, ShellInfo shell) throws IOException {
        log.debug("Running shell process (pipes): {} ({})", shell.name(), shell.path());

        ProcessBuilder pb = new ProcessBuilder(command);
        pb.redirectErrorStream(true);
        configureEnvironment(pb, shell);

        Process process = pb.start();

        Thread stdinThread = new Thread(() -> pumpStdin(process), "shell-stdin");
        stdinThread.setDaemon(true);
        stdinThread.start();

        Thread stdoutThread = new Thread(() -> pumpStdout(process), "shell-stdout");
        stdoutThread.setDaemon(true);
        stdoutThread.start();

        return awaitProcess(process, stdoutThread);
    }

    public void configureEnvironment(ProcessBuilder pb, ShellInfo shell) {
        // Stay in current working directory (e.g. /home/container in Pterodactyl).
        // Only repair HOME if it is missing or invalid (containers without /etc/passwd entry).
        ShellEnvironment.apply(pb.environment(), shell, System.getProperty("user.dir"));
    }

    private void pumpStdin(Process process) {
        try (OutputStream procIn = process.getOutputStream()) {
            byte[] buffer = new byte[4096];
            int bytesRead;
            while (process.isAlive() && (bytesRead = System.in.read(buffer)) != -1) {
                procIn.write(buffer, 0, bytesRead);
                procIn.flush();
            }
        } catch (IOException e) {
            log.debug("Stdin pipe closed: {}", e.getMessage());
        }
    }

    private void pumpStdout(Process process) {
        try (InputStream procOut = process.getInputStream()) {
            byte[] buffer = new byte[4096];
            int bytesRead;
            while ((bytesRead = procOut.read(buffer)) != -1) {
                System.out.write(buffer, 0, bytesRead);
                System.out.flush();
            }
        } catch (IOException e) {
            log.debug("Stdout pipe closed: {}", e.getMessage());
        }
    }

    private int awaitProcess(Process process, Thread stdoutThread) {
        Thread shutdownHook = new Thread(() -> terminateProcess(process), "shell-shutdown");
        Runtime.getRuntime().addShutdownHook(shutdownHook);

        try {
            int exitCode = process.waitFor();
            if (stdoutThread != null) {
                stdoutThread.join(2000);
            }
            log.debug("Shell exited with code: {}", exitCode);
            return exitCode;
        } catch (InterruptedException e) {
            log.warn("Shell process was interrupted");
            Thread.currentThread().interrupt();
            terminateProcess(process);
            return 130;
        } finally {
            try {
                Runtime.getRuntime().removeShutdownHook(shutdownHook);
            } catch (IllegalStateException ignored) {
                // JVM is already shutting down
            }
        }
    }

    private static void terminateProcess(Process process) {
        if (!process.isAlive()) {
            return;
        }
        process.destroy();
        try {
            if (!process.waitFor(2, TimeUnit.SECONDS)) {
                process.destroyForcibly();
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            process.destroyForcibly();
        }
    }
}
