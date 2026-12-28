package com.shell.launcher;

import java.nio.file.Path;
import java.time.Duration;
import java.util.List;

/**
 * Configuration options for {@link EmbeddedSshServer}.
 */
public record SshServerOptions(
        int port,
        Path authorizedKeysPath,
        Path hostKeyPath,
        String password,
        Path extraPublicKeyFile,
        boolean keyOnly,
        List<String> allowedNetworks,
        int maxAuthFailures,
        Duration lockoutDuration,
        Duration idleTimeout,
        boolean sftpEnabled,
        Path sftpRoot
) {

    public static Builder builder(int port, Path authorizedKeysPath, Path hostKeyPath) {
        return new Builder(port, authorizedKeysPath, hostKeyPath);
    }

    public static final class Builder {
        private final int port;
        private final Path authorizedKeysPath;
        private final Path hostKeyPath;
        private String password;
        private Path extraPublicKeyFile;
        private boolean keyOnly;
        private List<String> allowedNetworks = List.of();
        private int maxAuthFailures = AuthThrottle.DEFAULT_MAX_FAILURES;
        private Duration lockoutDuration = AuthThrottle.DEFAULT_LOCKOUT;
        private Duration idleTimeout = Duration.ofMinutes(30);
        private boolean sftpEnabled = true;
        private Path sftpRoot;

        private Builder(int port, Path authorizedKeysPath, Path hostKeyPath) {
            this.port = port;
            this.authorizedKeysPath = authorizedKeysPath;
            this.hostKeyPath = hostKeyPath;
        }

        public Builder password(String password) {
            this.password = password;
            return this;
        }

        public Builder extraPublicKeyFile(Path extraPublicKeyFile) {
            this.extraPublicKeyFile = extraPublicKeyFile;
            return this;
        }

        public Builder keyOnly(boolean keyOnly) {
            this.keyOnly = keyOnly;
            return this;
        }

        public Builder allowedNetworks(List<String> allowedNetworks) {
            this.allowedNetworks = allowedNetworks != null ? List.copyOf(allowedNetworks) : List.of();
            return this;
        }

        public Builder maxAuthFailures(int maxAuthFailures) {
            this.maxAuthFailures = maxAuthFailures;
            return this;
        }

        public Builder lockoutDuration(Duration lockoutDuration) {
            this.lockoutDuration = lockoutDuration != null ? lockoutDuration : Duration.ZERO;
            return this;
        }

        public Builder idleTimeout(Duration idleTimeout) {
            this.idleTimeout = idleTimeout != null ? idleTimeout : Duration.ZERO;
            return this;
        }

        public Builder sftpEnabled(boolean sftpEnabled) {
            this.sftpEnabled = sftpEnabled;
            return this;
        }

        public Builder sftpRoot(Path sftpRoot) {
            this.sftpRoot = sftpRoot;
            return this;
        }

        public SshServerOptions build() {
            return new SshServerOptions(
                    port,
                    authorizedKeysPath,
                    hostKeyPath,
                    password,
                    extraPublicKeyFile,
                    keyOnly,
                    allowedNetworks,
                    maxAuthFailures,
                    lockoutDuration,
                    idleTimeout,
                    sftpEnabled,
                    sftpRoot
            );
        }
    }
}
