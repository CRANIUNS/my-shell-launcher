package com.shell.launcher;

import com.shell.launcher.ShellExecutor.ExecutionMode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import picocli.CommandLine;
import picocli.CommandLine.ArgGroup;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;

import java.io.File;
import java.io.IOException;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.Callable;

@Command(
    name = "shell-launcher",
    version = "1.1.0",
    description = "Detecta shells disponíveis (zsh, bash, ash, dash, sh) e os executa interativamente. Compatível com Pterodactyl.",
    mixinStandardHelpOptions = true
)
public class ShellLauncher implements Callable<Integer> {

    private static final Logger log = LoggerFactory.getLogger(ShellLauncher.class);

    @Option(names = {"-s", "--shell"}, description = "Força shell específico por nome ou caminho (ex: zsh, bash, sh, /bin/bash)")
    String forcedShell;

    @Option(names = {"-c", "--command"}, description = "Executa um comando no shell detectado e retorna seu código de saída")
    String commandToRun;

    @Option(names = {"-l", "--list"}, description = "Lista os shells disponíveis no ambiente")
    boolean listShells;

    @ArgGroup(exclusive = true, multiplicity = "0..1")
    IoModeGroup ioMode;

    static class IoModeGroup {
        @Option(names = {"-p", "--pipes"}, description = "Força modo pipes para I/O (útil em containers sem TTY)")
        boolean usePipes;

        @Option(names = {"--inherit"}, description = "Força modo inheritIO direto (requer TTY para interatividade completa)")
        boolean useInherit;

        @Option(names = {"--pty"}, description = "Tenta alocar um PTY via python3 quando não houver TTY")
        boolean usePty;
    }

    @Option(names = {"--no-interactive"}, description = "Não abre o shell; apenas detecta e imprime o caminho")
    boolean noInteractive;

    @Option(names = {"--ssh-server"}, description = "Inicia servidor SSH embarcado (sem root/nss_wrapper)")
    boolean sshServer;

    @Option(names = {"--ssh-port"}, description = "Porta do servidor SSH (padrão: $SERVER_PORT ou 2222)")
    Integer sshPort;

    @Option(names = {"--ssh-key"}, description = "Caminho do authorized_keys (padrão: ~/.ssh/authorized_keys)")
    Path sshAuthorizedKeys;

    @Option(names = {"--ssh-password"}, description = "Senha opcional para autenticação SSH (padrão: $SSH_PASSWORD)")
    String sshPassword;

    @Option(names = {"--ssh-allow"}, split = ",", description = "IPs/CIDRs permitidos separados por vírgula (padrão: $SSH_ALLOWED_IPS)")
    List<String> sshAllow;

    @Option(names = {"--ssh-key-only"}, description = "Aceita apenas autenticação por chave pública (ou $SSH_KEY_ONLY=true)")
    boolean sshKeyOnly;

    @Option(names = {"--ssh-max-auth-failures"}, defaultValue = "5", description = "Máximo de falhas de senha antes de bloqueio temporário (0 desativa; padrão: 5)")
    int sshMaxAuthFailures;

    @Option(names = {"--ssh-lockout-minutes"}, defaultValue = "15", description = "Duração do bloqueio após falhas em minutos (padrão: 15)")
    long sshLockoutMinutes;

    @Option(names = {"--ssh-idle-timeout-minutes"}, defaultValue = "30", description = "Tempo limite de sessão ociosa em minutos (0 desativa; padrão: 30)")
    long sshIdleTimeoutMinutes;

    @Option(names = {"--no-sftp"}, description = "Desativa os subsistemas SFTP e SCP")
    boolean noSftp;

    @Option(names = {"--sftp-root"}, description = "Diretório raiz (jail) para sessões SFTP/SCP")
    Path sftpRoot;

    @Option(names = {"-q", "--quiet"}, description = "Suprime mensagens informativas de inicialização")
    boolean quiet;

    @Parameters(arity = "0..*", hidden = true)
    List<String> extraArgs;

    @Override
    public Integer call() {
        if (!validateExtraArgs()) {
            return CommandLine.ExitCode.USAGE;
        }

        ShellDetector detector = new ShellDetector();
        ShellExecutor executor = new ShellExecutor();

        if (listShells) {
            printShellList(detector);
            return CommandLine.ExitCode.OK;
        }

        Optional<ShellInfo> detected = resolveShell(detector);
        if (detected.isEmpty()) {
            return CommandLine.ExitCode.SOFTWARE;
        }
        ShellInfo shell = detected.get();

        if (noInteractive) {
            System.out.println(shell.path());
            return CommandLine.ExitCode.OK;
        }

        ExecutionMode mode = resolveExecutionMode();

        try {
            if (commandToRun != null) {
                if (!quiet) {
                    log.info("Executing command via {} ({})", shell.name(), shell.path());
                }
                return executor.executeCommand(shell, commandToRun, mode);
            }

            if (sshPort != null && !TomlConfig.isValidPort(sshPort)) {
                System.err.println("Erro: Porta SSH inválida (deve estar entre 1 e 65535): " + sshPort);
                return CommandLine.ExitCode.USAGE;
            }
            if (sshMaxAuthFailures < 0) {
                System.err.println("Erro: --ssh-max-auth-failures não pode ser negativo: " + sshMaxAuthFailures);
                return CommandLine.ExitCode.USAGE;
            }
            if (sshLockoutMinutes < 0) {
                System.err.println("Erro: --ssh-lockout-minutes não pode ser negativo: " + sshLockoutMinutes);
                return CommandLine.ExitCode.USAGE;
            }
            if (sshIdleTimeoutMinutes < 0) {
                System.err.println("Erro: --ssh-idle-timeout-minutes não pode ser negativo: " + sshIdleTimeoutMinutes);
                return CommandLine.ExitCode.USAGE;
            }

            List<String> allowedNetworks = resolveAllowedNetworks();
            try {
                IpFilter.parse(allowedNetworks);
            } catch (IllegalArgumentException e) {
                System.err.println("Erro: --ssh-allow inválido: " + e.getMessage());
                return CommandLine.ExitCode.USAGE;
            }

            TomlConfig toml = TomlConfig.read(resolvePortTomlPath());
            if (sshServer || sshPort != null || toml.port() != null || "true".equalsIgnoreCase(System.getenv("SSH_SERVER"))) {
                int port = resolveSshPort(toml.port());
                Path authKeys = resolveAuthorizedKeysPath();
                Path hostKey = Path.of(System.getProperty("user.dir", "."), ".ssh-server", "hostkey.ser");
                String pass = sshPassword != null ? sshPassword : System.getenv("SSH_PASSWORD");
                boolean keyOnly = sshKeyOnly || "true".equalsIgnoreCase(System.getenv("SSH_KEY_ONLY"));

                SshServerOptions options = SshServerOptions.builder(port, authKeys, hostKey)
                        .password(pass)
                        .extraPublicKeyFile(toml.publicKeyPath())
                        .keyOnly(keyOnly)
                        .allowedNetworks(allowedNetworks)
                        .maxAuthFailures(sshMaxAuthFailures)
                        .lockoutDuration(Duration.ofMinutes(sshLockoutMinutes))
                        .idleTimeout(Duration.ofMinutes(sshIdleTimeoutMinutes))
                        .sftpEnabled(!noSftp)
                        .sftpRoot(sftpRoot)
                        .build();

                EmbeddedSshServer server = new EmbeddedSshServer(shell, options);
                return server.startAndAwait();
            }

            if (!quiet) {
                log.info("Launching {} ({}) [mode={}]", shell.name(), shell.path(), executor.resolveMode(mode));
            }
            return executor.openInteractive(shell, mode);
        } catch (Exception e) {
            log.error("Erro ao executar shell {}: {}", shell.path(), e.getMessage());
            return CommandLine.ExitCode.SOFTWARE;
        }
    }

    private List<String> resolveAllowedNetworks() {
        if (sshAllow != null && !sshAllow.isEmpty()) {
            return sshAllow;
        }
        String envAllow = System.getenv("SSH_ALLOWED_IPS");
        if (envAllow != null && !envAllow.isBlank()) {
            return Arrays.stream(envAllow.split(","))
                    .map(String::trim)
                    .filter(s -> !s.isEmpty())
                    .toList();
        }
        return List.of();
    }

    private int resolveSshPort(Integer tomlPort) {
        if (sshPort != null) {
            return sshPort;
        }
        if (tomlPort != null) {
            return tomlPort;
        }
        String envPort = System.getenv("SERVER_PORT");
        if (envPort != null && !envPort.isBlank()) {
            Integer parsed = TomlConfig.parseValidPort(envPort);
            if (parsed != null) {
                return parsed;
            }
            log.warn("Variável SERVER_PORT inválida ({}), usando porta padrão 2222", envPort);
        }
        return 2222;
    }

    static Path resolvePortTomlPath() {
        try {
            Path codeSource = Path.of(ShellLauncher.class.getProtectionDomain().getCodeSource().getLocation().toURI());
            Path baseDir = Files.isRegularFile(codeSource) ? codeSource.getParent() : Path.of(System.getProperty("user.dir", "."));
            if (baseDir != null) {
                Path candidate = baseDir.resolve("port.toml");
                if (Files.isRegularFile(candidate)) {
                    return candidate;
                }
            }
        } catch (URISyntaxException | SecurityException ignored) {
        }
        return Path.of(System.getProperty("user.dir", "."), "port.toml");
    }

    public static Integer readPortFromToml(Path tomlPath) {
        return TomlConfig.read(tomlPath).port();
    }

    private Path resolveAuthorizedKeysPath() {
        if (sshAuthorizedKeys != null) {
            return sshAuthorizedKeys;
        }
        String home = System.getenv("HOME");
        if (home != null && !home.isBlank() && !"?" .equals(home) && new File(home).isDirectory()) {
            return Path.of(home, ".ssh", "authorized_keys");
        }
        return Path.of(System.getProperty("user.dir", "."), ".ssh", "authorized_keys");
    }

    private Optional<ShellInfo> resolveShell(ShellDetector detector) {
        if (forcedShell != null) {
            Optional<ShellInfo> found = detector.findByName(forcedShell);
            if (found.isEmpty()) {
                System.err.println("Erro: Shell não encontrado ou não executável: " + forcedShell);
                return Optional.empty();
            }
            if (!quiet) {
                log.info("Shell selecionado: {} ({})", found.get().name(), found.get().path());
            }
            return found;
        }

        Optional<ShellInfo> found = detector.detect();
        if (found.isEmpty()) {
            System.err.println("Erro: Nenhum shell suportado encontrado (zsh, bash, ash, dash, sh).");
            return Optional.empty();
        }
        if (!quiet) {
            log.info("Shell detectado: {} ({})", found.get().name(), found.get().path());
        }
        return found;
    }

    private ExecutionMode resolveExecutionMode() {
        if (ioMode == null) {
            return ExecutionMode.AUTO;
        }
        if (ioMode.usePipes) {
            return ExecutionMode.PIPES;
        }
        if (ioMode.useInherit) {
            return ExecutionMode.INHERIT;
        }
        if (ioMode.usePty) {
            return ExecutionMode.PTY;
        }
        return ExecutionMode.AUTO;
    }

    private boolean validateExtraArgs() {
        if (extraArgs == null || extraArgs.isEmpty()) {
            return true;
        }
        // Pterodactyl Minecraft/Java eggs often append "nogui" automatically
        for (String arg : extraArgs) {
            if (!"nogui".equalsIgnoreCase(arg)) {
                System.err.println("Argumento desconhecido: " + arg);
                return false;
            }
        }
        log.debug("Ignorando argumento padrão de egg Pterodactyl: nogui");
        return true;
    }

    private void printShellList(ShellDetector detector) {
        System.out.println("Shells disponíveis:");
        for (ShellInfo shell : detector.listAll()) {
            String status = shell.available() ? "✓" : "✗";
            System.out.printf("  %s %s (%s)%n", status, shell.name(), shell.path());
        }
    }

    public static void main(String[] args) {
        int exitCode = new CommandLine(new ShellLauncher()).execute(args);
        System.exit(exitCode);
    }
}
