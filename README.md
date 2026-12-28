# Shell Launcher (`v1.1.0`)

Detecta shells Unix disponíveis (`zsh`, `bash`, `ash`, `dash`, `sh` e entradas de `/etc/shells`) e os executa interativamente ou via servidor SSH embarcado **rootless** (com SFTP/SCP), compatível com containers Pterodactyl.

> **Aviso:** Verifique os Termos de Uso da sua hospedagem antes de expor acesso SSH em portas públicas do servidor.

---

## Objetivo

Oferecer um utilitário CLI compacto em Java 17 para ambientes containerizados sem privilégios de root (sem `setuid`, `nss_wrapper` ou daemon OpenSSH), capaz de detectar o melhor shell disponível, executar sessões interativas via `inheritIO`, pipes ou PTY e disponibilizar acesso SSH/SFTP/SCP com proteções básicas ativas por padrão.

---

## Arquitetura

| Componente | Arquivo | Responsabilidade |
| --- | --- | --- |
| CLI principal | `ShellLauncher.java` | Parsing de opções (Picocli), resolução de shell/porta/allowlist e inicialização local ou SSH |
| Detecção de shell | `ShellDetector.java` | Busca `zsh`, `bash`, `ash`, `dash`, `sh`, `PATH` e `/etc/shells` validando executáveis e nomes seguros |
| Execução local | `ShellExecutor.java` | Modos `AUTO`, `INHERIT`, `PIPES` e `PTY` (via `python3`), pumping de streams e encerramento gracioso |
| Ambiente compartilhado | `ShellEnvironment.java` | Configura `TERM`, `SHELL`, repara `HOME` inválido e resolve executáveis no `PATH` |
| Modelo | `ShellInfo.java` | Record `(name, path, available)` |
| Servidor SSH | `EmbeddedSshServer.java` | Servidor Apache MINA SSHD com PTY via Pty4J (fallback para pipes), SFTP/SCP, auditoria e bloqueio de forwarding |
| Opções SSH | `SshServerOptions.java` | Record e builder de configuração do servidor SSH |
| Proteção contra força bruta | `AuthThrottle.java` | Contador thread-safe por IP com janela e lockout temporário |
| Allowlist de rede | `IpFilter.java` | Validação de IP/CIDR IPv4, IPv6 e IPv4-mapeado (`::ffff:a.b.c.d`) sem consultas DNS |
| Configuração TOML | `TomlConfig.java` | Leitor minimalista de `port.toml` (`port`/`ssh_port` e `public_key`/`ssh_pub`) |

---

## Tecnologias e Dependências

- **Java 17+** e **Apache Maven** (`maven-shade-plugin` `3.6.0` para gerar fat JAR)
- **Picocli** `4.7.6` (CLI)
- **Apache MINA SSHD** `2.14.0` (`sshd-core`, `sshd-sftp`, `sshd-scp`)
- **Pty4J** `0.13.4` (alocação de PTY para sessões SSH interativas)
- **EdDSA** (`net.i2p.crypto:eddsa` `0.3.0`)
- **SLF4J Simple** `2.0.13` (`src/main/resources/simplelogger.properties`)
- **JUnit** `3.8.1` (escopo `test`)

---

## Instalação e Build

Requer **Java 17+** e **Maven**:

```bash
git clone https://github.com/CRANIUNS/my-shell-launcher.git
cd my-shell-launcher

# Compilar, executar testes e gerar o fat JAR
mvn -B verify
```

Para apenas empacotar sem a fase de verificação completa:

```bash
mvn package
```

O JAR executável (fat JAR via `maven-shade-plugin`) é gerado em:

```text
target/shell-launcher-1.1.0.jar
```

---

## Uso e Exemplos

```bash
java -jar target/shell-launcher-1.1.0.jar [opções]
```

Argumentos extras iguais a `nogui` (adicionados automaticamente por alguns eggs Pterodactyl) são ignorados.

### Exemplos rápidos

```bash
# Listar shells disponíveis no ambiente
java -jar target/shell-launcher-1.1.0.jar --list

# Apenas detectar e imprimir o caminho do shell
java -jar target/shell-launcher-1.1.0.jar --no-interactive

# Executar um comando específico e repassar o código de saída
java -jar target/shell-launcher-1.1.0.jar -q -s sh -c "echo ok"

# Abrir shell em modo pipes ou tentando PTY via python3
java -jar target/shell-launcher-1.1.0.jar --pipes
java -jar target/shell-launcher-1.1.0.jar --pty

# Iniciar servidor SSH embarcado em modo somente chave, com allowlist e SFTP jail
java -jar target/shell-launcher-1.1.0.jar \
  --ssh-server \
  --ssh-port 2222 \
  --ssh-key-only \
  --ssh-key ~/.ssh/authorized_keys \
  --ssh-allow 127.0.0.1,10.0.0.0/8 \
  --sftp-root /caminho/permitido
```

### Opções da CLI

| Opção | Descrição |
| --- | --- |
| `-s`, `--shell <shell>` | Força shell específico por nome ou caminho (ex.: `zsh`, `bash`, `sh`, `/bin/bash`) |
| `-c`, `--command <cmd>` | Executa um comando no shell detectado e retorna seu código de saída |
| `-l`, `--list` | Lista os shells disponíveis no ambiente |
| `-p`, `--pipes` | Força modo pipes para I/O (útil em containers sem TTY) |
| `--inherit` | Força modo `inheritIO` direto (requer TTY para interatividade completa) |
| `--pty` | Tenta alocar um PTY via `python3` quando não houver TTY |
| `--no-interactive` | Não abre o shell; apenas detecta e imprime o caminho |
| `--ssh-server` | Inicia servidor SSH embarcado (sem root/`nss_wrapper`) |
| `--ssh-port <porta>` | Porta do servidor SSH (`1`–`65535`; padrão: `$SERVER_PORT` ou `2222`) |
| `--ssh-key <caminho>` | Caminho do `authorized_keys` (padrão: `~/.ssh/authorized_keys`) |
| `--ssh-password <senha>` | Senha opcional para autenticação SSH (padrão: `$SSH_PASSWORD`) |
| `--ssh-allow <lista>` | IPs/CIDRs permitidos separados por vírgula (padrão: `$SSH_ALLOWED_IPS`) |
| `--ssh-key-only` | Aceita apenas autenticação por chave pública (ou `$SSH_KEY_ONLY=true`) |
| `--ssh-max-auth-failures <n>` | Máximo de falhas de senha antes de bloqueio temporário (`0` desativa; padrão: `5`) |
| `--ssh-lockout-minutes <m>` | Duração do bloqueio após falhas em minutos (padrão: `15`) |
| `--ssh-idle-timeout-minutes <m>` | Tempo limite de sessão ociosa em minutos (`0` desativa; padrão: `30`) |
| `--no-sftp` | Desativa os subsistemas SFTP e SCP |
| `--sftp-root <dir>` | Diretório raiz (jail) para sessões SFTP/SCP |
| `-q`, `--quiet` | Suprime mensagens informativas de inicialização |
| `-h`, `--help` | Exibe ajuda |
| `-V`, `--version` | Exibe versão |

---

## Variáveis de Ambiente

Consulte [`.env.example`](.env.example) como referência para exportação ou configuração no container (o programa lê diretamente do ambiente do processo; não carrega `.env` automaticamente).

| Variável | Função |
| --- | --- |
| `SERVER_PORT` | Porta padrão do servidor SSH quando `--ssh-port` e `port.toml` não definem uma porta válida |
| `SSH_SERVER` | Se igual a `true` (case-insensitive), inicia o servidor SSH embarcado automaticamente |
| `SSH_PASSWORD` | Senha opcional para autenticação SSH (comparada em tempo constante) |
| `SSH_PUBLIC_KEY` | Chave(s) pública(s) OpenSSH autorizadas diretamente via ambiente |
| `SSH_ALLOWED_IPS` | Lista de IPs/CIDRs permitidos separados por vírgula |
| `SSH_KEY_ONLY` | Se igual a `true` (case-insensitive), desativa autenticação por senha |

---

## Configuração via `port.toml`

Se existir um arquivo `port.toml` no diretório do JAR (ou no diretório atual), ele é lido automaticamente. Quando uma porta válida é encontrada, o servidor SSH é iniciado automaticamente.

```toml
[ssh]
port = 26879
public_key = "keys/id.pub"
```

- Chaves de porta aceitas: `port` ou `ssh_port` (faixa válida: `1`–`65535`).
- Chaves de arquivo de chave pública aceitas: `public_key` ou `ssh_pub`. Caminhos relativos são resolvidos a partir do diretório onde está o `port.toml`.
- Comentários com `#` e cabeçalhos `[seção]` são ignorados.

### Ordem de prioridade da porta SSH

1. `--ssh-port`
2. `port.toml` (`port` / `ssh_port`)
3. `SERVER_PORT`
4. `2222`

### Chave do host SSH

A chave do host EC é gerada e persistida automaticamente em `.ssh-server/hostkey.ser` (relativo ao diretório de trabalho atual, ignorado pelo `.gitignore`).

---

## Segurança e SFTP/SCP

O servidor SSH embarcado inclui proteções ativas por padrão:

- **Allowlist de IP/CIDR (`--ssh-allow` / `SSH_ALLOWED_IPS`)**: aceita IPv4, IPv6 e IPv4-mapeado (`::ffff:a.b.c.d`) sem consultas DNS.
- **Bloqueio contra força bruta**: após `--ssh-max-auth-failures` falhas de senha (padrão `5`) dentro de 10 minutos, o IP é bloqueado por `--ssh-lockout-minutes` (padrão `15`). Tentativas de chave pública não incrementam o contador.
- **Modo somente chave (`--ssh-key-only` / `SSH_KEY_ONLY`)**: desativa autenticação por senha e `keyboard-interactive`.
- **Timeouts**: máximo de 6 tentativas de autenticação por conexão, timeout de autenticação de 60 segundos e timeout de ociosidade configurável (`--ssh-idle-timeout-minutes`, padrão `30`).
- **Auditoria**: eventos de conexão, desconexão, sucesso/falha/negação de autenticação e lockout são registrados no logger `com.shell.launcher.audit`.
- **Encaminhamento de portas desativado**: túneis SSH (`-L`/`-R`) são explicitamente bloqueados (`RejectAllForwardingFilter`).
- **SFTP e SCP**: habilitados por padrão (compatível com VS Code Remote-SSH e `sftp`/`scp`). Use `--sftp-root <dir>` para aplicar jail via `VirtualFileSystemFactory` ou `--no-sftp` para desativar ambos.

---

## Testes e CI

```bash
# Executar apenas os testes unitários e de integração
mvn test

# Pipeline completo (compilação, testes e empacotamento)
mvn -B verify
```

Suítes incluídas (`src/test/java/com/shell/`):
- `AppTest.java` — detecção de shells, flags zsh em pipe, reparo de `HOME`, CLI, leitura de `port.toml`, servidor SSH embarcado, lockout, allowlist, key-only e SFTP jail/disabled.
- `AuthThrottleTest.java` — bloqueio, expiração de janela e reset após sucesso.
- `IpFilterTest.java` — IPv4/CIDR, IPv6, IPv4-mapeado e rejeição de especificações inválidas.

O workflow de CI está definido em [`.github/workflows/build.yml`](.github/workflows/build.yml) (JDK 17 Temurin, `mvn -B verify`).

---

## Estrutura do Projeto

```text
my-shell-launcher/
├── .github/workflows/
│   └── build.yml
├── src/
│   ├── main/
│   │   ├── java/com/shell/launcher/
│   │   │   ├── AuthThrottle.java
│   │   │   ├── EmbeddedSshServer.java
│   │   │   ├── IpFilter.java
│   │   │   ├── ShellDetector.java
│   │   │   ├── ShellEnvironment.java
│   │   │   ├── ShellExecutor.java
│   │   │   ├── ShellInfo.java
│   │   │   ├── ShellLauncher.java
│   │   │   ├── SshServerOptions.java
│   │   │   └── TomlConfig.java
│   │   └── resources/
│   │       └── simplelogger.properties
│   └── test/java/com/shell/
│       ├── AppTest.java
│       ├── AuthThrottleTest.java
│       └── IpFilterTest.java
├── .env.example
├── .gitignore
├── LICENSE
├── README.md
└── pom.xml
```

---

## Estado Atual e Limitações Conhecidas

- **Bind em `0.0.0.0`:** o servidor SSH escuta em todas as interfaces da porta configurada; em ambientes expostos, combine com `--ssh-allow`, firewall e `--ssh-key-only`.
- **Rootless:** executa sempre com o UID/GID atual do container (sem troca de usuário via `setuid`).
- **Sistemas POSIX/Unix:** detecção voltada a `/bin`, `/usr/bin`, `/usr/local/bin`, `/sbin`, `/usr/sbin`, `PATH` e `/etc/shells`. O modo `--pty` local depende de `python3` no `PATH` (com fallback automático para pipes).
- **Framework de testes legado:** utiliza JUnit `3.8.1`.
- **Dependências empacotadas no fat JAR:** o `maven-shade-plugin` agrega bibliotecas de terceiros sob suas próprias licenças (incluindo Apache-2.0, MIT, CC0-1.0 e EPL-1.0 no caso do `pty4j`).

---

## Licença

O código-fonte deste projeto é distribuído sob a **MIT License** — consulte [`LICENSE`](LICENSE) para o texto integral (`Copyright (c) 2026 CRANIUNS`).

Ela permite uso pessoal e comercial, modificação, distribuição e sublicenciamento, desde que o aviso de copyright e o texto da licença sejam preservados. Dependências externas resolvidas pelo Maven permanecem sob suas respectivas licenças.
