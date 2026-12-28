package com.shell.launcher;

import com.pty4j.PtyProcess;
import com.pty4j.PtyProcessBuilder;
import com.pty4j.WinSize;
import org.apache.sshd.common.config.keys.AuthorizedKeyEntry;
import org.apache.sshd.common.config.keys.KeyUtils;
import org.apache.sshd.common.config.keys.PublicKeyEntryResolver;
import org.apache.sshd.common.file.virtualfs.VirtualFileSystemFactory;
import org.apache.sshd.common.session.Session;
import org.apache.sshd.common.session.SessionListener;
import org.apache.sshd.core.CoreModuleProperties;
import org.apache.sshd.scp.server.ScpCommandFactory;
import org.apache.sshd.server.Environment;
import org.apache.sshd.server.ExitCallback;
import org.apache.sshd.server.Signal;
import org.apache.sshd.server.SshServer;
import org.apache.sshd.server.auth.pubkey.PublickeyAuthenticator;
import org.apache.sshd.server.channel.ChannelSession;
import org.apache.sshd.server.command.Command;
import org.apache.sshd.server.config.keys.AuthorizedKeysAuthenticator;
import org.apache.sshd.server.forward.RejectAllForwardingFilter;
import org.apache.sshd.server.keyprovider.SimpleGeneratorHostKeyProvider;
import org.apache.sshd.server.session.ServerSession;
import org.apache.sshd.sftp.server.SftpSubsystemFactory;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.StringReader;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;

/**
 * Embedded rootless SSH server powered by Apache MINA SSHD + Pty4J.
 * Runs in the container's existing UID/GID without requiring setuid, nss_wrapper, or OpenSSH.
 */
public class EmbeddedSshServer {

    private static final Logger log = LoggerFactory.getLogger(EmbeddedSshServer.class);
    private static final Logger audit = LoggerFactory.getLogger("com.shell.launcher.audit");

    private final ShellInfo shell;
    private final SshServerOptions options;
    private SshServer sshd;

    public EmbeddedSshServer(ShellInfo shell, int port, Path authorizedKeysPath, Path hostKeyPath, String password) {
        this(shell, port, authorizedKeysPath, hostKeyPath, password, null);
    }

    public EmbeddedSshServer(
            ShellInfo shell,
            int port,
            Path authorizedKeysPath,
            Path hostKeyPath,
            String password,
            Path extraPublicKeyFile
    ) {
        this(shell, SshServerOptions.builder(port, authorizedKeysPath, hostKeyPath)
                .password(password)
                .extraPublicKeyFile(extraPublicKeyFile)
                .build());
    }

    public EmbeddedSshServer(ShellInfo shell, SshServerOptions options) {
        this.shell = shell;
        this.options = options;
    }

    public int startAndAwait() throws IOException {
        start();
        CountDownLatch stopLatch = new CountDownLatch(1);
        Thread shutdownHook = new Thread(() -> {
            stop();
            stopLatch.countDown();
        }, "ssh-shutdown");
        Runtime.getRuntime().addShutdownHook(shutdownHook);

        try {
            stopLatch.await();
            return 0;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            stop();
            return 130;
        } finally {
            try {
                Runtime.getRuntime().removeShutdownHook(shutdownHook);
            } catch (IllegalStateException ignored) {
            }
        }
    }

    public void start() throws IOException {
        Path hostKeyPath = options.hostKeyPath();
        if (hostKeyPath.getParent() != null) {
            Files.createDirectories(hostKeyPath.getParent());
        }

        IpFilter ipFilter = IpFilter.parse(options.allowedNetworks());
        AuthThrottle throttle = new AuthThrottle(
                options.maxAuthFailures(),
                AuthThrottle.DEFAULT_WINDOW,
                options.lockoutDuration()
        );

        sshd = SshServer.setUpDefaultServer();
        sshd.setHost("0.0.0.0");
        sshd.setPort(options.port());

        CoreModuleProperties.MAX_AUTH_REQUESTS.set(sshd, 6);
        CoreModuleProperties.AUTH_TIMEOUT.set(sshd, Duration.ofSeconds(60));
        if (options.idleTimeout() != null && !options.idleTimeout().isZero() && !options.idleTimeout().isNegative()) {
            CoreModuleProperties.IDLE_TIMEOUT.set(sshd, options.idleTimeout());
        }

        sshd.setForwardingFilter(RejectAllForwardingFilter.INSTANCE);

        SimpleGeneratorHostKeyProvider hostKeyProvider = new SimpleGeneratorHostKeyProvider(hostKeyPath);
        hostKeyProvider.setAlgorithm(KeyUtils.EC_ALGORITHM);
        sshd.setKeyPairProvider(hostKeyProvider);

        boolean hasConfiguredPassword = options.password() != null && !options.password().isEmpty();
        boolean passwordEnabled = hasConfiguredPassword && !options.keyOnly();

        if (options.keyOnly() && hasConfiguredPassword) {
            log.info("Autenticação por senha desativada (--ssh-key-only)");
        } else if (passwordEnabled) {
            log.warn("Autenticação por senha habilitada; recomenda-se usar chave pública (--ssh-key-only)");
        }

        sshd.setPublickeyAuthenticator(buildPublicKeyAuthenticator(ipFilter, throttle, passwordEnabled));

        if (passwordEnabled) {
            byte[] expectedBytes = options.password().getBytes(StandardCharsets.UTF_8);
            sshd.setPasswordAuthenticator((username, pass, session) -> {
                String ip = clientIp(session);
                if (!ipFilter.isAllowed(clientInet(session))) {
                    audit.warn("auth.denied ip={} user={} method=password reason=not-allowed", ip, username);
                    return false;
                }
                if (throttle.isBlocked(ip)) {
                    audit.warn("auth.denied ip={} user={} method=password reason=lockout", ip, username);
                    return false;
                }
                if (pass == null) {
                    throttle.recordFailure(ip);
                    audit.warn("auth.failure ip={} user={} method=password", ip, username);
                    return false;
                }
                boolean ok = MessageDigest.isEqual(expectedBytes, pass.getBytes(StandardCharsets.UTF_8));
                if (ok) {
                    throttle.recordSuccess(ip);
                    audit.info("auth.success ip={} user={} method=password", ip, username);
                } else {
                    throttle.recordFailure(ip);
                    audit.warn("auth.failure ip={} user={} method=password", ip, username);
                }
                return ok;
            });
        } else {
            sshd.setKeyboardInteractiveAuthenticator(null);
        }

        sshd.addSessionListener(new SessionListener() {
            @Override
            public void sessionCreated(Session session) {
                audit.info("session.open ip={}", clientIp(session));
            }

            @Override
            public void sessionClosed(Session session) {
                audit.info("session.close ip={} user={}", clientIp(session), session.getUsername());
            }
        });

        sshd.setShellFactory(channel -> new PtyShellCommand(shell, null));

        if (options.sftpEnabled()) {
            sshd.setSubsystemFactories(List.of(new SftpSubsystemFactory.Builder().build()));
            sshd.setCommandFactory(new ScpCommandFactory.Builder()
                    .withDelegate((channel, command) -> new PtyShellCommand(shell, command))
                    .build());
            if (options.sftpRoot() != null) {
                Path root = options.sftpRoot().toAbsolutePath().normalize();
                Files.createDirectories(root);
                sshd.setFileSystemFactory(new VirtualFileSystemFactory(root));
            }
        } else {
            sshd.setCommandFactory((channel, command) -> new PtyShellCommand(shell, command));
        }

        sshd.start();
        int boundPort = sshd.getPort();
        String allowDesc = ipFilter.allowsAll() ? "any" : String.join(",", options.allowedNetworks());
        log.info("SSH server listening on 0.0.0.0:{} (shell={}, sftp={}, allow={})",
                boundPort, shell.path(), options.sftpEnabled() ? "on" : "off", allowDesc);
    }

    public int getPort() {
        return sshd != null ? sshd.getPort() : options.port();
    }

    public void stop() {
        if (sshd != null) {
            try {
                sshd.stop(true);
            } catch (IOException e) {
                log.debug("Error stopping SSH server: {}", e.getMessage());
            }
        }
    }

    private PublickeyAuthenticator buildPublicKeyAuthenticator(
            IpFilter ipFilter,
            AuthThrottle throttle,
            boolean passwordEnabled
    ) {
        List<PublicKey> staticKeys = new ArrayList<>();

        String envKey = System.getenv("SSH_PUBLIC_KEY");
        if (envKey != null && !envKey.isBlank()) {
            loadKeysFromString(envKey, "SSH_PUBLIC_KEY", staticKeys);
        }

        Path extraPublicKeyFile = options.extraPublicKeyFile();
        if (extraPublicKeyFile != null) {
            if (Files.isRegularFile(extraPublicKeyFile)) {
                loadKeysFromFile(extraPublicKeyFile, staticKeys);
            } else {
                log.warn("Chave pública configurada não encontrada em {}", extraPublicKeyFile);
            }
        }

        Path authorizedKeysPath = options.authorizedKeysPath();
        boolean hasAuthKeysFile = authorizedKeysPath != null && Files.isRegularFile(authorizedKeysPath);
        if (staticKeys.isEmpty() && !hasAuthKeysFile && !passwordEnabled) {
            log.warn("Nenhum método de autenticação configurado; todas as conexões serão rejeitadas (defina SSH_PUBLIC_KEY, SSH_PASSWORD ou crie {})", authorizedKeysPath);
        }

        AuthorizedKeysAuthenticator fileAuthenticator = authorizedKeysPath != null
                ? new AuthorizedKeysAuthenticator(authorizedKeysPath)
                : null;

        return (username, key, session) -> {
            String ip = clientIp(session);
            if (!ipFilter.isAllowed(clientInet(session))) {
                audit.warn("auth.denied ip={} user={} method=publickey reason=not-allowed", ip, username);
                return false;
            }
            if (throttle.isBlocked(ip)) {
                audit.warn("auth.denied ip={} user={} method=publickey reason=lockout", ip, username);
                return false;
            }

            boolean matched = false;
            for (PublicKey allowed : staticKeys) {
                if (KeyUtils.compareKeys(allowed, key)) {
                    matched = true;
                    break;
                }
            }
            if (!matched && fileAuthenticator != null && Files.isRegularFile(authorizedKeysPath)) {
                matched = fileAuthenticator.authenticate(username, key, session);
            }

            if (matched) {
                throttle.recordSuccess(ip);
                audit.info("auth.success ip={} user={} method=publickey fingerprint={}",
                        ip, username, KeyUtils.getFingerPrint(key));
            }
            return matched;
        };
    }

    private static SocketAddress resolveClientAddress(Session session) {
        if (session == null) {
            return null;
        }
        if (session instanceof ServerSession serverSession) {
            SocketAddress clientAddr = serverSession.getClientAddress();
            if (clientAddr != null) {
                return clientAddr;
            }
        }
        return session.getRemoteAddress();
    }

    static InetAddress clientInet(Session session) {
        SocketAddress addr = resolveClientAddress(session);
        if (addr instanceof InetSocketAddress inet) {
            return inet.getAddress();
        }
        return null;
    }

    static String clientIp(Session session) {
        SocketAddress addr = resolveClientAddress(session);
        if (addr instanceof InetSocketAddress inet) {
            InetAddress resolved = inet.getAddress();
            return resolved != null ? resolved.getHostAddress() : inet.getHostString();
        }
        return addr != null ? String.valueOf(addr) : "unknown";
    }

    private void loadKeysFromString(String content, String source, List<PublicKey> target) {
        try {
            List<AuthorizedKeyEntry> entries = AuthorizedKeyEntry.readAuthorizedKeys(new StringReader(content), true);
            resolveEntries(entries, source, target);
        } catch (Exception e) {
            log.warn("Failed to parse {}: {}", source, e.getMessage());
        }
    }

    private void loadKeysFromFile(Path path, List<PublicKey> target) {
        try {
            List<AuthorizedKeyEntry> entries = AuthorizedKeyEntry.readAuthorizedKeys(path);
            resolveEntries(entries, path.toString(), target);
        } catch (Exception e) {
            log.warn("Failed to parse public keys from {}: {}", path, e.getMessage());
        }
    }

    private void resolveEntries(List<AuthorizedKeyEntry> entries, String source, List<PublicKey> target) {
        for (AuthorizedKeyEntry entry : entries) {
            try {
                PublicKey resolved = entry.resolvePublicKey(null, PublicKeyEntryResolver.IGNORING);
                if (resolved != null) {
                    target.add(resolved);
                }
            } catch (Exception e) {
                log.warn("Failed to resolve public key from {}: {}", source, e.getMessage());
            }
        }
    }

    private static class PtyShellCommand implements Command {

        private final ShellInfo shell;
        private final String execCommand;
        private InputStream in;
        private OutputStream out;
        private OutputStream err;
        private ExitCallback callback;
        private Process process;

        PtyShellCommand(ShellInfo shell, String execCommand) {
            this.shell = shell;
            this.execCommand = execCommand;
        }

        @Override
        public void setInputStream(InputStream in) {
            this.in = in;
        }

        @Override
        public void setOutputStream(OutputStream out) {
            this.out = out;
        }

        @Override
        public void setErrorStream(OutputStream err) {
            this.err = err;
        }

        @Override
        public void setExitCallback(ExitCallback callback) {
            this.callback = callback;
        }

        @Override
        public void start(ChannelSession channel, Environment env) throws IOException {
            Map<String, String> procEnv = new HashMap<>(System.getenv());
            env.getEnv().forEach(procEnv::put);
            String cwd = ShellEnvironment.workingDirectory();
            ShellEnvironment.apply(procEnv, shell, cwd);

            if (execCommand != null) {
                startExec(cwd, procEnv);
            } else {
                startInteractivePty(cwd, procEnv, env);
            }
        }

        private void startExec(String cwd, Map<String, String> procEnv) throws IOException {
            ProcessBuilder pb = new ProcessBuilder(shell.path(), "-c", execCommand);
            pb.directory(new File(cwd));
            pb.environment().putAll(procEnv);
            process = pb.start();
            pumpAndAwait(process, false);
        }

        private void startInteractivePty(String cwd, Map<String, String> procEnv, Environment env) throws IOException {
            int cols = parseInt(env.getEnv().get(Environment.ENV_COLUMNS), 80);
            int rows = parseInt(env.getEnv().get(Environment.ENV_LINES), 24);

            try {
                PtyProcess pty = new PtyProcessBuilder(new String[]{shell.path(), "-i"})
                        .setDirectory(cwd)
                        .setEnvironment(procEnv)
                        .setInitialColumns(cols)
                        .setInitialRows(rows)
                        .setRedirectErrorStream(true)
                        .start();
                process = pty;

                env.addSignalListener((ch, signal) -> {
                    if (signal == Signal.WINCH && pty.isAlive()) {
                        int newCols = parseInt(env.getEnv().get(Environment.ENV_COLUMNS), 80);
                        int newRows = parseInt(env.getEnv().get(Environment.ENV_LINES), 24);
                        pty.setWinSize(new WinSize(newCols, newRows));
                    }
                }, Signal.WINCH);

                pumpAndAwait(pty, true);
            } catch (Throwable t) {
                log.warn("Pty4J unavailable ({}), falling back to pipes", t.getMessage());
                ShellExecutor executor = new ShellExecutor();
                List<String> cmd = executor.buildInteractiveCommand(shell, true);
                ProcessBuilder pb = new ProcessBuilder(cmd);
                pb.directory(new File(cwd));
                pb.environment().putAll(procEnv);
                pb.redirectErrorStream(true);
                process = pb.start();
                pumpAndAwait(process, true);
            }
        }

        private void pumpAndAwait(Process proc, boolean mergedStderr) {
            Thread inThread = new Thread(() -> copyStream(in, proc.getOutputStream(), true), "ssh-in");
            inThread.setDaemon(true);
            inThread.start();

            Thread outThread = new Thread(() -> copyStream(proc.getInputStream(), out, false), "ssh-out");
            outThread.setDaemon(true);
            outThread.start();

            Thread errThread = null;
            if (!mergedStderr && err != null) {
                errThread = new Thread(() -> copyStream(proc.getErrorStream(), err, false), "ssh-err");
                errThread.setDaemon(true);
                errThread.start();
            }

            Thread finalErrThread = errThread;
            Thread waitThread = new Thread(() -> {
                int exitCode = 0;
                try {
                    exitCode = proc.waitFor();
                    outThread.join(1000);
                    if (finalErrThread != null) {
                        finalErrThread.join(1000);
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    exitCode = 130;
                } finally {
                    if (callback != null) {
                        callback.onExit(exitCode);
                    }
                }
            }, "ssh-wait");
            waitThread.setDaemon(true);
            waitThread.start();
        }

        private static void copyStream(InputStream source, OutputStream target, boolean closeTargetOnEof) {
            if (source == null || target == null) {
                return;
            }
            try {
                byte[] buffer = new byte[4096];
                int n;
                while ((n = source.read(buffer)) != -1) {
                    target.write(buffer, 0, n);
                    target.flush();
                }
                if (closeTargetOnEof) {
                    target.close();
                }
            } catch (IOException ignored) {
            }
        }

        private static int parseInt(String value, int fallback) {
            if (value == null) {
                return fallback;
            }
            try {
                int parsed = Integer.parseInt(value.trim());
                return parsed > 0 ? parsed : fallback;
            } catch (NumberFormatException e) {
                return fallback;
            }
        }

        @Override
        public void destroy(ChannelSession channel) {
            if (process != null && process.isAlive()) {
                process.destroyForcibly();
            }
        }
    }
}
