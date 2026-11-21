# Implantação

## Uma instância e um banco por cliente

Cada cliente recebe sua própria instância do serviço e seu próprio banco no SQL Server, todos com a **mesma imagem** (`deploy/Dockerfile`). O que muda entre clientes é só configuração: `Deployment__Id`, conexão, issuer, audiences, chave de assinatura, origens permitidas, remetente de e-mail, cookies e tempos de sessão (ver [configuration.md](configuration.md)).

Separação garantida por cliente:

- usuários, sessões, auditoria e chaves do Data Protection ficam no banco do cliente;
- o `ApplicationDiscriminator` do Data Protection é `identity:<Deployment__Id>`, então um cookie antiforgery ou um segredo TOTP de um cliente não é aceito por outro, mesmo com o mesmo certificado;
- os contadores de rate limiting usam o prefixo `identity:<Deployment__Id>:` no Redis;
- cada cliente tem seu par de chaves JWT e seu `issuer`.

## Provisionar o banco dedicado em um SQL Server existente

O DBA do cliente executa uma vez, com uma conta administrativa (por exemplo `sa` ou membro de `sysadmin`), o script idempotente [`deploy/sql/provision-database.sql`](../deploy/sql/provision-database.sql). Os valores entram como variáveis do `sqlcmd`, que também aceita variáveis de ambiente (assim as senhas não ficam na linha de comando):

```bash
export DatabaseName=IdentityClienteX
export MigratorLogin=identity_migrator_clientex MigratorPassword='<senha forte>'
export AppLogin=identity_app_clientex AppPassword='<senha forte>'
export SQLCMDPASSWORD='<senha do administrador do SQL Server>'
sqlcmd -S sql.cliente.example -U sa -b -i deploy/sql/provision-database.sql
```

As senhas não podem conter aspas simples. O script:

1. cria o banco, se não existir, e liga `READ_COMMITTED_SNAPSHOT` (leituras de validação de sessão não bloqueiam nem entram em deadlock com revogações concorrentes; a API registra um aviso na inicialização se ele estiver desligado);
2. cria ou atualiza os dois logins (`CHECK_POLICY = ON`) e recusa `sa` ou logins `sysadmin`;
3. cria o schema `auth` e as roles `identity_migrator_role` (`CREATE TABLE/VIEW/PROCEDURE/FUNCTION` no banco e `CONTROL` só no schema `auth`) e `identity_runtime_role` (`SELECT/INSERT/UPDATE/DELETE` no schema `auth`);
4. falha se algum dos dois logins pertencer a `db_owner`, `db_securityadmin`, `db_accessadmin` ou `db_ddladmin`.

Depois de cada execução, o migrator nega à role de runtime `UPDATE/DELETE` em `auth.AuditEvents` (auditoria só aceita inserção) e qualquer escrita em `auth.__EFMigrationsHistory`. A credencial de runtime nunca executa DDL (teste `Provisioning_script_creates_least_privilege_logins_for_migrations_and_runtime`).

## Migrations automáticas ao subir

Contrato, igual para todo ambiente: **uma tarefa única roda `migrate` com a credencial de migração antes de liberar a API; se ela falhar, a API não sobe.**

No Docker Compose (`docker compose up`):

```text
sqlserver (healthy) → db-provision (exit 0) → migrator (exit 0) → identity-api (healthy) → proxy
```

- `migrator` é a mesma imagem com o comando `migrate` e a conexão `ConnectionStrings__Migrations`. Ele espera o SQL Server aceitar conexões (`Migrations__WaitTimeoutSeconds`), pega a trava `sp_getapplock` `identity:migrations` (várias réplicas ou deploys concorrentes esperam em fila, `Migrations__LockTimeoutSeconds`), aplica as migrations pendentes e sai com `0`. Em banco já migrado, registra `Database already up to date` e sai com `0`.
- `identity-api` depende de `service_completed_successfully` do migrator. Mesmo que alguém suba a API sem o migrator, ela confere no início se falta alguma migration e **recusa iniciar**; o readiness (`/health/ready`) também devolve `503` com migrations pendentes.
- `db-provision` existe só no Compose local, que cria o SQL Server do zero. Em um SQL Server do cliente, o provisionamento é o passo do DBA acima.

Outros ambientes, com o mesmo contrato:

| Plataforma | Como rodar o migrator |
| --- | --- |
| Kubernetes | `Job` (ou `initContainer` do Deployment) com `args: ["migrate"]`, Secret com `ConnectionStrings__Migrations`, `backoffLimit` baixo; o Deployment da API só é aplicado depois que o Job termina (Helm hook `pre-install,pre-upgrade` ou etapa do pipeline). Várias réplicas e deploys simultâneos ficam serializados pela trava do SQL Server. |
| Azure Container Apps / ECS / Cloud Run | tarefa ou job one-shot com a mesma imagem e o comando `migrate`, executada pelo pipeline antes da revisão nova da API. |
| VM com Docker | `docker compose up -d` (o contrato já está no Compose). |

Nunca use a conexão de migração na API: a credencial de runtime não tem permissão de DDL.

## Primeiro administrador

Não há senha padrão nem usuário semeado. O primeiro administrador é criado por um comando controlado, que só funciona enquanto **nenhum** administrador existir:

```bash
docker compose exec identity-api dotnet Identity.Api.dll bootstrap-admin --email admin@cliente.example --display-name "Administrador"
```

1. O comando cria o usuário administrador **sem senha** e um token de ativação de uso único (`PasswordReset__ActivationTokenHours`, 72 h por padrão), guardado só como hash.
2. O link de ativação é enviado pelo remetente configurado (no Compose local, para o Mailpit em `http://127.0.0.1:8025`). `--print-link` imprime o link no terminal em vez de enviar; use só em sessão interativa, porque a saída pode parar em logs.
3. O administrador abre o link e define a senha (`POST /api/auth/password/reset`).
4. No primeiro login, com `Mfa__RequiredForAdministrators=true`, a API responde `mfa_enrollment_required`; ele cadastra o TOTP e recebe os códigos de recuperação.
5. Uma segunda execução do comando termina com código `3` e não altera nada. Se o e-mail falhar (código `4`), corrija o SMTP e use `POST /api/auth/password/forgot` com o mesmo endereço.

Demais usuários são criados por um administrador autenticado com MFA (`POST /api/admin/users`); a conta nasce sem senha e recebe um link de ativação.

## Rotação da chave de assinatura (sobreposição das chaves públicas)

Os consumidores aceitam qualquer chave publicada em `/.well-known/jwks.json` e recarregam o JWKS quando encontram um `kid` desconhecido (`RefreshOnIssuerKeyNotFound`) ou a cada `AutomaticRefreshInterval`.

1. **Publicar a próxima chave.** Gere o par novo (`openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out next.pem`; `openssl pkey -in next.pem -pubout -out next.pub.pem`). Adicione a pública como `Jwt__AdditionalPublicKeys__0__KeyId=2027-05-a` e `__PublicKeyPath`. Faça o deploy. O JWKS passa a ter as duas chaves; a assinatura continua com a atual.
2. **Esperar** pelo menos o intervalo de atualização do JWKS dos consumidores (10 min no exemplo).
3. **Trocar a chave ativa.** `Jwt__SigningKey__KeyId=2027-05-a` e `PrivateKeyPath` para a chave nova; mova a pública antiga para `AdditionalPublicKeys`. Deploy.
4. **Esperar** `Jwt__AccessTokenMinutes` + `Jwt__ClockSkewSeconds` (10 min + 30 s por padrão): é o tempo de vida do último token assinado pela chave antiga.
5. **Remover** a pública antiga de `AdditionalPublicKeys` e apague a privada antiga do cofre.

Chave comprometida: troque a ativa imediatamente e remova a antiga do JWKS sem janela. Sessões com refresh válido continuariam emitindo tokens novos (agora com a chave nova); para forçar novo login de todos, revogue as sessões: por usuário com `POST /api/admin/users/{id}/sessions/revoke`, ou de uma vez com a credencial de migração executando `UPDATE auth.Users SET SecurityStamp = SecurityStamp + 1;` (toda sessão compara o carimbo do usuário e passa a ser recusada no refresh, nas rotas do serviço e na consulta de sessão).

A chave privada vem sempre de um segredo externo (arquivo montado ou variável injetada pelo cofre) e nunca é gerada pela aplicação.

## Data Protection entre réplicas

Usado pelo antiforgery e pela proteção dos segredos TOTP. As chaves ficam na tabela `auth.DataProtectionKeys` do banco do cliente (todas as réplicas compartilham), cifradas com o certificado de `DataProtection__CertificatePath` (PFX montado como segredo). Use `DataProtection__RequireCertificate=true` fora do desenvolvimento. **Perder o certificado ou a tabela invalida os segredos TOTP** já cadastrados: inclua ambos no backup. Para trocar o certificado, monte o novo e mantenha o antigo disponível até as chaves antigas expirarem (90 dias por padrão).

## Redis indisponível

O Redis é a única fonte dos contadores de rate limit e guarda o registro de tokens Turnstile já usados (usuários e sessões ficam no SQL Server). Não existe mais contador em memória: com várias réplicas, um contador local multiplicaria o limite pelo número de réplicas. Se o Redis cair:

| Rota | Política | Comportamento |
| --- | --- | --- |
| `POST /api/auth/login` | `login` | **sempre** `503 rate_limit_unavailable` com `Retry-After: 30` e mensagem localizada; a Cloudflare não é chamada. |
| `POST /api/auth/refresh` | `refresh` | `FailOpen` por padrão: a renovação continua para não derrubar sessões válidas; a rotação e a detecção de reuso seguem no SQL Server. |
| `/api/auth/login/mfa*` | `mfa` | `FailClosed` por padrão (`503`). O desafio já tem limite próprio de tentativas no SQL Server. |
| `/api/account/mfa/*`, `password/change` | `mfa`, `password-change` (por usuário) | `FailClosed` por padrão (`503`). |
| `password/forgot`, `password/reset` | `password-forgot`, `password-reset` | `FailClosed` por padrão (`503`). |
| `logout`, `logout-all`, `me`, `/api/admin/*`, `/internal/*`, JWKS, health | sem rate limit | continuam funcionando. |

O padrão vem de `RateLimiting__RedisFailureMode` (`FailClosed`) e pode ser trocado por política em `RateLimiting__Policies__<nome>__RedisFailureMode`, exceto no `login`. Durante a queda, `/health/ready` responde `Degraded` (HTTP 200), para o orquestrador não tirar de circulação réplicas que ainda atendem as rotas acima; métrica `identity.rate_limit.store_failures{policy}` e log de aviso com `Policy` e `FailureMode`. A conexão com o Redis é aberta na inicialização e se restabelece sozinha quando ele volta (`resilience_test.py` para e religa o Redis da stack). O Redis do Compose não persiste dados: ao reiniciar, os contadores recomeçam. O bloqueio por conta no SQL Server continua valendo em todos os casos.

## Proxies confiáveis

`X-Forwarded-For` e `X-Forwarded-Proto` só são aceitos de `ReverseProxy__KnownProxies`/`KnownNetworks`, com `ForwardLimit=1` (vale só o valor mais à direita, anexado pelo proxy imediato). No Compose, o Caddy e o `cloudflared` têm IPs fixos na rede `edge` e são os únicos confiáveis; o Caddy substitui o `X-Forwarded-For` recebido do cliente pelo endereço real da conexão. Sem proxy configurado, esses cabeçalhos são ignorados (testes `Forwarded_for_is_honored_only_from_trusted_proxies` e `Client_cannot_pick_its_partition_with_forwarding_headers`). É esse endereço que define a partição do rate limit e o `remoteip` enviado ao Turnstile.

## Observabilidade

- `/health/live`: só o processo. `/health/ready`: SQL Server alcançável e sem migration pendente, Redis (`Degraded` se indisponível ou com o rate limit desligado).
- Logs JSON no console (`Logging__Console__FormatterName=json`) e via OpenTelemetry quando `OTEL_EXPORTER_OTLP_ENDPOINT` estiver definido.
- Traces: ASP.NET Core, HttpClient e SqlClient, mais eventos `identity.security_event` no span da requisição.
- Métricas: `identity.security.events{event,outcome}`, `identity.rate_limit.rejections{policy}`, `identity.rate_limit.store_failures{policy}`, `identity.turnstile.verifications{outcome,reason}`, além das métricas de ASP.NET Core e runtime. Nenhum identificador pessoal (usuário, e-mail, IP) é usado como label.
- Auditoria persistida em `auth.AuditEvents`: login (sucesso, falha, bloqueio, MFA), bloqueio de conta, renovação (rotação, reemissão, reuso), logout, revogações, troca e recuperação de senha, MFA, criação/desativação de usuários e bootstrap.
