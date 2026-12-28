package com.shell;

import com.shell.launcher.EmbeddedSshServer;
import com.shell.launcher.ShellDetector;
import com.shell.launcher.ShellExecutor;
import com.shell.launcher.ShellExecutor.ExecutionMode;
import com.shell.launcher.ShellInfo;
import com.shell.launcher.ShellLauncher;
import com.shell.launcher.SshServerOptions;
import com.shell.launcher.TomlConfig;
import junit.framework.TestCase;
import org.apache.sshd.client.SshClient;
import org.apache.sshd.client.session.ClientSession;
import org.apache.sshd.common.config.keys.PublicKeyEntry;
import org.apache.sshd.sftp.client.SftpClient;
import org.apache.sshd.sftp.client.SftpClientFactory;
import picocli.CommandLine;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.List;
import java.util.Optional;

public class AppTest extends TestCase {

    public void testDetectorPriorityAndIgnoresDirectories() throws Exception {
        Path tempDir = Files.createTempDirectory("shell-test");
        try {
            // Create a directory named "zsh" (executable bit set on dir) - must NOT match
            Path fakeZshDir = tempDir.resolve("zsh");
            Files.createDirectory(fakeZshDir);

            // Create executable "bash" file
            Path fakeBash = tempDir.resolve("bash");
            Files.writeString(fakeBash, "#!/bin/sh\nexit 0\n");
            fakeBash.toFile().setExecutable(true);

            ShellDetector detector = new ShellDetector(
                    List.of("zsh", "bash", "sh"),
                    List.of(tempDir.toString()),
                    "",
                    tempDir.resolve("nonexistent-shells")
            );

            Optional<ShellInfo> detected = detector.detect();
            assertTrue(detected.isPresent());
            assertEquals("bash", detected.get().name());
            assertEquals(fakeBash.toAbsolutePath().toString(), detected.get().path());
        } finally {
            deleteRecursively(tempDir.toFile());
        }
    }

    public void testDetectorRejectsUnsafeShellNames() {
        ShellDetector detector = new ShellDetector();
        assertFalse(detector.findByName("bash; echo hacked").isPresent());
        assertFalse(detector.findByName("").isPresent());
        assertFalse(detector.findByName("   ").isPresent());
    }

    public void testDetectorFindsByExplicitPathAndEtcShells() throws Exception {
        Path tempDir = Files.createTempDirectory("shell-etc-test");
        try {
            Path customShell = tempDir.resolve("mysh");
            Files.writeString(customShell, "#!/bin/sh\nexit 0\n");
            customShell.toFile().setExecutable(true);

            Path etcShells = tempDir.resolve("shells");
            Files.writeString(etcShells, "# comment\n" + customShell.toAbsolutePath() + "\n");

            ShellDetector detector = new ShellDetector(
                    List.of("zsh", "bash", "sh"),
                    List.of(),
                    "",
                    etcShells
            );

            Optional<ShellInfo> byPath = detector.findByName(customShell.toAbsolutePath().toString());
            assertTrue(byPath.isPresent());
            assertEquals("mysh", byPath.get().name());

            Optional<ShellInfo> fallback = detector.detect();
            assertTrue(fallback.isPresent());
            assertEquals("mysh", fallback.get().name());
        } finally {
            deleteRecursively(tempDir.toFile());
        }
    }

    public void testExecutorZshPipeCommandFlags() {
        ShellExecutor executor = new ShellExecutor();
        ShellInfo zsh = new ShellInfo("zsh", "/bin/zsh", true);
        ShellInfo bash = new ShellInfo("bash", "/bin/bash", true);

        assertEquals(
                List.of("/bin/zsh", "-o", "NO_ZLE", "-o", "NO_PROMPT_SP", "-i"),
                executor.buildInteractiveCommand(zsh, true)
        );
        assertEquals(
                List.of("/bin/zsh", "-i"),
                executor.buildInteractiveCommand(zsh, false)
        );
        assertEquals(
                List.of("/bin/bash", "-i"),
                executor.buildInteractiveCommand(bash, true)
        );
    }

    public void testExecutorRepairsInvalidHomeEnvironment() {
        ShellExecutor executor = new ShellExecutor();
        ShellInfo sh = new ShellInfo("sh", "/bin/sh", true);

        ProcessBuilder pb = new ProcessBuilder("/bin/sh");
        pb.environment().put("HOME", "?");
        executor.configureEnvironment(pb, sh);

        assertEquals("/bin/sh", pb.environment().get("SHELL"));
        assertNotNull(pb.environment().get("TERM"));
        assertEquals(System.getProperty("user.dir"), pb.environment().get("HOME"));
    }

    public void testExecutorCommandExitCode() throws Exception {
        ShellDetector detector = new ShellDetector();
        ShellInfo sh = detector.findByName("sh").orElseThrow();
        ShellExecutor executor = new ShellExecutor();

        int code = executor.executeCommand(sh, "exit 42", ExecutionMode.PIPES);
        assertEquals(42, code);
    }

    public void testLauncherCliModes() {
        int listExit = new CommandLine(new ShellLauncher()).execute("--list");
        assertEquals(0, listExit);

        int noInteractiveExit = new CommandLine(new ShellLauncher()).execute("--no-interactive", "-s", "sh");
        assertEquals(0, noInteractiveExit);

        int cmdWithNoguiExit = new CommandLine(new ShellLauncher()).execute("-q", "-s", "sh", "-c", "exit 7", "nogui");
        assertEquals(7, cmdWithNoguiExit);

        int missingShellExit = new CommandLine(new ShellLauncher()).execute("-s", "nonexistent-shell-xyz");
        assertEquals(1, missingShellExit);

        int badArgExit = new CommandLine(new ShellLauncher()).execute("unexpected-arg");
        assertEquals(CommandLine.ExitCode.USAGE, badArgExit);
    }

    public void testEmbeddedSshServerCommandExecution() throws Exception {
        Path tempDir = Files.createTempDirectory("ssh-server-test");
        try {
            ShellInfo sh = new ShellDetector().findByName("sh").orElseThrow();
            Path hostKey = tempDir.resolve("hostkey.ser");
            Path authKeys = tempDir.resolve("authorized_keys");

            EmbeddedSshServer server = new EmbeddedSshServer(sh, 0, authKeys, hostKey, "secret123");
            server.start();
            try (SshClient client = SshClient.setUpDefaultClient()) {
                client.start();
                try (ClientSession session = client.connect("container", "127.0.0.1", server.getPort())
                        .verify(5000).getSession()) {
                    session.addPasswordIdentity("secret123");
                    session.auth().verify(5000);

                    ByteArrayOutputStream out = new ByteArrayOutputStream();
                    session.executeRemoteCommand("echo ssh-works", out, System.err, null);
                    assertEquals("ssh-works", out.toString().trim());
                }
            } finally {
                server.stop();
            }
        } finally {
            deleteRecursively(tempDir.toFile());
        }
    }

    public void testReadPortFromToml() throws Exception {
        Path tempDir = Files.createTempDirectory("toml-test");
        try {
            Path toml = tempDir.resolve("port.toml");
            Files.writeString(toml, "# Porta SSH\n[ssh]\nport = 26879\n");
            assertEquals(Integer.valueOf(26879), ShellLauncher.readPortFromToml(toml));

            Files.writeString(toml, "ssh_port = \"2222\"\n");
            assertEquals(Integer.valueOf(2222), ShellLauncher.readPortFromToml(toml));

            assertNull(ShellLauncher.readPortFromToml(tempDir.resolve("missing.toml")));
        } finally {
            deleteRecursively(tempDir.toFile());
        }
    }

    public void testTomlConfigReadsPortAndPublicKeyInAnyOrder() throws Exception {
        Path tempDir = Files.createTempDirectory("toml-order-test");
        try {
            Path toml = tempDir.resolve("port.toml");
            Path expectedKey = tempDir.resolve("keys/id.pub").toAbsolutePath().normalize();

            Files.writeString(toml, "public_key = \"keys/id.pub\"\nport = 2200\n");
            TomlConfig keyFirst = TomlConfig.read(toml);
            assertEquals(Integer.valueOf(2200), keyFirst.port());
            assertEquals(expectedKey, keyFirst.publicKeyPath());

            Files.writeString(toml, "port = 2200\nssh_pub = 'keys/id.pub'\n");
            TomlConfig portFirst = TomlConfig.read(toml);
            assertEquals(Integer.valueOf(2200), portFirst.port());
            assertEquals(expectedKey, portFirst.publicKeyPath());
        } finally {
            deleteRecursively(tempDir.toFile());
        }
    }

    public void testTomlConfigRejectsInvalidPort() throws Exception {
        Path tempDir = Files.createTempDirectory("toml-invalid-test");
        try {
            Path toml = tempDir.resolve("port.toml");
            Files.writeString(toml, "port = 70000\n");
            assertNull(TomlConfig.read(toml).port());

            Files.writeString(toml, "port = abc\n");
            assertNull(TomlConfig.read(toml).port());
        } finally {
            deleteRecursively(tempDir.toFile());
        }
    }

    public void testEmbeddedSshServerRejectsWrongPassword() throws Exception {
        Path tempDir = Files.createTempDirectory("ssh-wrong-pass-test");
        try {
            ShellInfo sh = new ShellDetector().findByName("sh").orElseThrow();
            Path hostKey = tempDir.resolve("hostkey.ser");
            Path authKeys = tempDir.resolve("authorized_keys");

            EmbeddedSshServer server = new EmbeddedSshServer(sh, 0, authKeys, hostKey, "secret123");
            server.start();
            try (SshClient client = SshClient.setUpDefaultClient()) {
                client.start();
                try (ClientSession session = client.connect("container", "127.0.0.1", server.getPort())
                        .verify(5000).getSession()) {
                    session.addPasswordIdentity("errada");
                    try {
                        session.auth().verify(5000);
                        fail("Expected authentication failure for wrong password");
                    } catch (Exception expected) {
                        // expected
                    }
                }
            } finally {
                server.stop();
            }
        } finally {
            deleteRecursively(tempDir.toFile());
        }
    }

    public void testEmbeddedSshServerAcceptsTomlPublicKey() throws Exception {
        Path tempDir = Files.createTempDirectory("ssh-toml-key-test");
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
            kpg.initialize(256);
            KeyPair kp = kpg.generateKeyPair();

            Path pubKeyFile = tempDir.resolve("id_ecdsa.pub");
            Files.writeString(pubKeyFile, PublicKeyEntry.toString(kp.getPublic()) + "\n");

            ShellInfo sh = new ShellDetector().findByName("sh").orElseThrow();
            Path hostKey = tempDir.resolve("hostkey.ser");
            Path authKeys = tempDir.resolve("authorized_keys");

            EmbeddedSshServer server = new EmbeddedSshServer(sh, 0, authKeys, hostKey, null, pubKeyFile);
            server.start();
            try (SshClient client = SshClient.setUpDefaultClient()) {
                client.start();
                try (ClientSession session = client.connect("container", "127.0.0.1", server.getPort())
                        .verify(5000).getSession()) {
                    session.addPublicKeyIdentity(kp);
                    session.auth().verify(5000);

                    ByteArrayOutputStream out = new ByteArrayOutputStream();
                    session.executeRemoteCommand("echo ok", out, System.err, null);
                    assertEquals("ok", out.toString().trim());
                }
            } finally {
                server.stop();
            }
        } finally {
            deleteRecursively(tempDir.toFile());
        }
    }

    public void testEmbeddedSshServerLockoutAfterFailures() throws Exception {
        Path tempDir = Files.createTempDirectory("ssh-lockout-test");
        try {
            ShellInfo sh = new ShellDetector().findByName("sh").orElseThrow();
            Path hostKey = tempDir.resolve("hostkey.ser");
            Path authKeys = tempDir.resolve("authorized_keys");

            SshServerOptions options = SshServerOptions.builder(0, authKeys, hostKey)
                    .password("secret123")
                    .maxAuthFailures(2)
                    .build();
            EmbeddedSshServer server = new EmbeddedSshServer(sh, options);
            server.start();
            try (SshClient client = SshClient.setUpDefaultClient()) {
                client.start();
                for (int i = 0; i < 2; i++) {
                    try (ClientSession session = client.connect("container", "127.0.0.1", server.getPort())
                            .verify(5000).getSession()) {
                        session.addPasswordIdentity("wrong");
                        try {
                            session.auth().verify(5000);
                            fail("Expected auth failure on attempt " + i);
                        } catch (Exception expected) {
                            // expected
                        }
                    }
                }
                try (ClientSession session = client.connect("container", "127.0.0.1", server.getPort())
                        .verify(5000).getSession()) {
                    session.addPasswordIdentity("secret123");
                    try {
                        session.auth().verify(5000);
                        fail("Expected lockout even with correct password");
                    } catch (Exception expected) {
                        // expected
                    }
                }
            } finally {
                server.stop();
            }
        } finally {
            deleteRecursively(tempDir.toFile());
        }
    }

    public void testEmbeddedSshServerAllowlist() throws Exception {
        Path tempDir = Files.createTempDirectory("ssh-allowlist-test");
        try {
            ShellInfo sh = new ShellDetector().findByName("sh").orElseThrow();
            Path hostKey = tempDir.resolve("hostkey.ser");
            Path authKeys = tempDir.resolve("authorized_keys");

            SshServerOptions deniedOpts = SshServerOptions.builder(0, authKeys, hostKey)
                    .password("secret123")
                    .allowedNetworks(List.of("10.0.0.0/8"))
                    .build();
            EmbeddedSshServer deniedServer = new EmbeddedSshServer(sh, deniedOpts);
            deniedServer.start();
            try (SshClient client = SshClient.setUpDefaultClient()) {
                client.start();
                try (ClientSession session = client.connect("container", "127.0.0.1", deniedServer.getPort())
                        .verify(5000).getSession()) {
                    session.addPasswordIdentity("secret123");
                    try {
                        session.auth().verify(5000);
                        fail("Expected denial for IP outside allowlist");
                    } catch (Exception expected) {
                        // expected
                    }
                }
            } finally {
                deniedServer.stop();
            }

            SshServerOptions allowedOpts = SshServerOptions.builder(0, authKeys, hostKey)
                    .password("secret123")
                    .allowedNetworks(List.of("127.0.0.1"))
                    .build();
            EmbeddedSshServer allowedServer = new EmbeddedSshServer(sh, allowedOpts);
            allowedServer.start();
            try (SshClient client = SshClient.setUpDefaultClient()) {
                client.start();
                try (ClientSession session = client.connect("container", "127.0.0.1", allowedServer.getPort())
                        .verify(5000).getSession()) {
                    session.addPasswordIdentity("secret123");
                    session.auth().verify(5000);
                }
            } finally {
                allowedServer.stop();
            }
        } finally {
            deleteRecursively(tempDir.toFile());
        }
    }

    public void testEmbeddedSshServerKeyOnlyRejectsPassword() throws Exception {
        Path tempDir = Files.createTempDirectory("ssh-keyonly-test");
        try {
            ShellInfo sh = new ShellDetector().findByName("sh").orElseThrow();
            Path hostKey = tempDir.resolve("hostkey.ser");
            Path authKeys = tempDir.resolve("authorized_keys");

            SshServerOptions options = SshServerOptions.builder(0, authKeys, hostKey)
                    .password("secret123")
                    .keyOnly(true)
                    .build();
            EmbeddedSshServer server = new EmbeddedSshServer(sh, options);
            server.start();
            try (SshClient client = SshClient.setUpDefaultClient()) {
                client.start();
                try (ClientSession session = client.connect("container", "127.0.0.1", server.getPort())
                        .verify(5000).getSession()) {
                    session.addPasswordIdentity("secret123");
                    try {
                        session.auth().verify(5000);
                        fail("Expected password auth to be rejected in key-only mode");
                    } catch (Exception expected) {
                        // expected
                    }
                }
            } finally {
                server.stop();
            }
        } finally {
            deleteRecursively(tempDir.toFile());
        }
    }

    public void testEmbeddedSshServerSftpJailReadWrite() throws Exception {
        Path tempDir = Files.createTempDirectory("ssh-sftp-test");
        try {
            Path sftpRoot = tempDir.resolve("root");
            ShellInfo sh = new ShellDetector().findByName("sh").orElseThrow();
            Path hostKey = tempDir.resolve("hostkey.ser");
            Path authKeys = tempDir.resolve("authorized_keys");

            SshServerOptions options = SshServerOptions.builder(0, authKeys, hostKey)
                    .password("secret123")
                    .sftpEnabled(true)
                    .sftpRoot(sftpRoot)
                    .build();
            EmbeddedSshServer server = new EmbeddedSshServer(sh, options);
            server.start();
            try (SshClient client = SshClient.setUpDefaultClient()) {
                client.start();
                try (ClientSession session = client.connect("container", "127.0.0.1", server.getPort())
                        .verify(5000).getSession()) {
                    session.addPasswordIdentity("secret123");
                    session.auth().verify(5000);

                    try (SftpClient sftp = SftpClientFactory.instance().createSftpClient(session)) {
                        try (OutputStream out = sftp.write("/hello.txt")) {
                            out.write("hi".getBytes(StandardCharsets.UTF_8));
                        }
                        assertEquals("hi", Files.readString(sftpRoot.resolve("hello.txt"), StandardCharsets.UTF_8));

                        try (InputStream in = sftp.read("/hello.txt")) {
                            assertEquals("hi", new String(in.readAllBytes(), StandardCharsets.UTF_8));
                        }
                    }
                }
            } finally {
                server.stop();
            }
        } finally {
            deleteRecursively(tempDir.toFile());
        }
    }

    public void testEmbeddedSshServerSftpDisabled() throws Exception {
        Path tempDir = Files.createTempDirectory("ssh-no-sftp-test");
        try {
            ShellInfo sh = new ShellDetector().findByName("sh").orElseThrow();
            Path hostKey = tempDir.resolve("hostkey.ser");
            Path authKeys = tempDir.resolve("authorized_keys");

            SshServerOptions options = SshServerOptions.builder(0, authKeys, hostKey)
                    .password("secret123")
                    .sftpEnabled(false)
                    .build();
            EmbeddedSshServer server = new EmbeddedSshServer(sh, options);
            server.start();
            try (SshClient client = SshClient.setUpDefaultClient()) {
                client.start();
                try (ClientSession session = client.connect("container", "127.0.0.1", server.getPort())
                        .verify(5000).getSession()) {
                    session.addPasswordIdentity("secret123");
                    session.auth().verify(5000);

                    try (SftpClient ignored = SftpClientFactory.instance().createSftpClient(session)) {
                        fail("Expected SFTP subsystem to be disabled");
                    } catch (Exception expected) {
                        // expected
                    }
                }
            } finally {
                server.stop();
            }
        } finally {
            deleteRecursively(tempDir.toFile());
        }
    }

    private static void deleteRecursively(File file) {
        File[] children = file.listFiles();
        if (children != null) {
            for (File child : children) {
                deleteRecursively(child);
            }
        }
        file.delete();
    }
}
