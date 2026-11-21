# Arquitetura e decisões

## Camadas

| Projeto | Responsabilidade | Depende de |
| --- | --- | --- |
| `Identity.Domain` | Agregados com invariantes: `User` (status, carimbo de segurança, bloqueio, MFA, códigos de recuperação) e `Session` (gerações de refresh, ociosidade, prazo absoluto, revogação). Também `PasswordResetToken`, `MfaChallenge`, `AuditEvent`. | nada |
| `Identity.Application` | Casos de uso como handlers de comando e de consulta (CQRS), política de senha, TOTP, códigos de recuperação, trilha de auditoria. Define as portas que a infraestrutura implementa. | Domain, EF Core (abstrações de `DbSet`) |
| `Identity.Infrastructure` | `IdentityDbContext` (SQL Server, schema `auth`), migrations, travas de linha, emissão/validação de JWT, Data Protection, SMTP, rate limiting no Redis, cliente do Siteverify do Turnstile, métricas. | Application |
| `Identity.Api` | Endpoints mínimos, filtros (rate limit, CSRF, validação com FluentValidation, Turnstile), autenticação JwtBearer e cliente de serviço, CORS, localização por `Accept-Language`, cabeçalhos, health checks, OpenTelemetry, CLI. | Infrastructure |

**CQRS sem mediador.** Cada caso de uso é uma classe `*Handler` injetada diretamente no endpoint. Comandos alteram estado dentro de uma transação; consultas usam `AsNoTracking`. Não há biblioteca de mediação: a separação vem dos tipos, sem uma abstração que não resolveria um problema concreto.

**DbContext direto.** Os handlers usam `IIdentityDbContext` (os `DbSet` do EF) em vez de repositórios genéricos. As únicas operações específicas do SQL Server ficam atrás da interface: `LockUserAsync`/`LockSessionAsync` (`UPDLOCK, ROWLOCK`), `LockAdministratorsAsync` (`sp_getapplock`) e `ExecuteInTransactionAsync`.

## Invariantes do domínio

- `User`: e-mail normalizado e único; nome entre 1 e 100 caracteres; trocar senha, desativar, reativar, revogar sessões e desligar MFA incrementam `SecurityStamp` (toda sessão guarda o carimbo do momento do login, e um carimbo diferente invalida a sessão); bloqueio por conta conta falhas dentro de uma janela e não é prolongado por tentativas durante o bloqueio; um passo TOTP nunca é aceito duas vezes; códigos de recuperação são de uso único e pertencem ao usuário.
- `Session`: o refresh token apresentado precisa ser da geração atual (rotação) ou da anterior dentro da janela de tolerância; qualquer outro reuso revoga a sessão inteira; ociosidade e prazo absoluto encerram a sessão; o access token nunca expira depois da sessão.
- `PasswordResetToken` e `MfaChallenge`: uso único, expiração curta e validade só enquanto o `SecurityStamp` do usuário não mudar.

## Concorrência no SQL Server

| Situação | Mecanismo |
| --- | --- |
| Refresh em paralelo com o mesmo token | transação com `SELECT … WITH (UPDLOCK, ROWLOCK)` na linha da sessão; os pedidos são serializados por sessão |
| Revogação concorrente (logout, logout-all, desativação, troca de senha) | a revogação precisa da mesma linha; se vier depois, o refresh seguinte encontra a sessão revogada; se vier antes, o token recém-rotacionado pertence a uma sessão revogada |
| Falhas de login simultâneas | trava da linha do usuário antes de aplicar a regra de bloqueio do domínio (contagem exata, testada com 12 tentativas paralelas) |
| Login concorrente com troca de senha | `RowVersion` do usuário; um login lido antes da troca falha ao gravar |
| Dois administradores desativando um ao outro | `sp_getapplock` exclusivo na transação; o segundo vê que só resta um administrador ativo e recebe `409` |
| Leitura da sessão a cada requisição enquanto outra transação revoga | `READ_COMMITTED_SNAPSHOT` ligado no banco pelo provisionamento: o leitor vê a última versão confirmada sem pedir *shared locks*, eliminando o deadlock leitor × escritor (encontrado pela CI no teste dos administradores concorrentes) |
| Migrations de várias réplicas/deploys | `sp_getapplock` de sessão `identity:migrations` no migrator (além da trava própria do EF) |

### Perda de resposta durante a renovação

Rotação estrita (todo reuso revoga) derruba usuários legítimos quando a resposta do refresh se perde na rede ou quando duas abas renovam ao mesmo tempo. A sessão aceita a **geração imediatamente anterior** por `Session:RefreshReuseGraceSeconds` (20 s por padrão; `0` desliga) e emite um novo token irmão da geração atual, sem avançar a geração. Depois da janela, ou para gerações mais antigas, o reuso é tratado como roubo e a sessão é revogada. Risco residual aceito: quem roubar o token anterior e usá-lo dentro da janela recebe um token válido; a janela curta e o cookie `HttpOnly` limitam esse cenário.

## Fluxo de autenticação

```text
POST /api/auth/login ──► rate limit (Redis) ──► CSRF ──► validação ──► Turnstile (Siteverify) ──► senha ok? ──► MFA ativo? ──► 200 {status: mfa_required, mfaToken}
                     │                 admin sem MFA e obrigatório? ──► 200 {status: mfa_enrollment_required, mfaToken}
                     │                 senão ──► 200 {status: authenticated, accessToken} + cookie de refresh
                     ├► 429 rate_limited / 503 rate_limit_unavailable (Redis fora) / 400 invalid_request / 400 turnstile_failed / 503 turnstile_unavailable
                     └► falha ──► 401 genérico (mesma resposta para conta inexistente, senha errada, bloqueio, conta desativada)
POST /api/auth/login/mfa  {mfaToken, code | recoveryCode} ──► sessão com amr [pwd, otp, mfa] ou [pwd, mfa]
POST /api/auth/login/mfa/enrollment(/confirm)            ──► cadastro do TOTP no primeiro acesso do administrador
POST /api/auth/refresh (cookie + CSRF)                    ──► rotação
```

Os endpoints só delegam ao handler e traduzem o resultado em HTTP. Formato de entrada fica nos validators; estado (credenciais, MFA, autorização, revogação) fica nos handlers e no domínio.

## Fora de escopo nesta fase

OpenID Connect, OAuth como servidor de autorização, login social, SSO, refresh por corpo para clientes nativos e autorização de negócio (papéis por empresa/unidade ficam nos consumidores).
