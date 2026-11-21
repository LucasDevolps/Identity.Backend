# Configuração por ambiente

Toda configuração vem de `appsettings.json` (sem segredos), variáveis de ambiente (`Secao__Chave`) ou arquivos montados como segredo. A API **recusa iniciar** com configuração inválida (validação na inicialização) e não registra os valores recusados.

## Obrigatórias

| Chave | Exemplo | Observação |
| --- | --- | --- |
| `Deployment__Id` | `cliente-exemplo` | `^[a-z0-9][a-z0-9-]{1,39}$`. Separa chaves do Data Protection e contadores do Redis por implantação. |
| `ConnectionStrings__Identity` | `Server=sql;Database=IdentityCliente;User ID=identity_app;Password=…;Encrypt=True` | Credencial de **runtime** (só DML). |
| `ConnectionStrings__Migrations` | idem com `identity_migrator` | Usada só pelo comando `migrate`. |
| `ConnectionStrings__Redis` | `redis:6379,password=…,abortConnect=false` | Obrigatória sempre que o rate limit ou o Turnstile estiverem ligados (padrão). |
| `RateLimiting__PartitionKey` | 48 caracteres aleatórios | Obrigatória em `Production` (mínimo 32). Chave do HMAC das partições do rate limit; igual em todas as réplicas da implantação. |
| `Turnstile__SecretKeyPath` (ou `Turnstile__SecretKey`) | `/run/secrets/turnstile_secret_key` | Chave secreta do widget Turnstile. Veja [turnstile.md](turnstile.md#configuração). |
| `Turnstile__ExpectedHostnames__0..n`, `Turnstile__ExpectedAction` | `app.cliente.example`, `login` | Obrigatórios em `Production` com chave real. |
| `Jwt__Issuer` | `https://auth.cliente.example` | URI absoluta, igual ao que os consumidores validam. |
| `Jwt__Audiences__0..n` | `https://api.cliente.example` | O token carrega todas as audiences configuradas. |
| `Jwt__SigningKey__KeyId` | `2026-11-a` | Vai no cabeçalho `kid`. |
| `Jwt__SigningKey__PrivateKeyPath` | `/run/secrets/jwt_signing_key` | PEM EC P-256 (ES256) ou RSA ≥ 2048 (RS256). Alternativa: `PrivateKeyPem` (variável de ambiente injetada pelo cofre). |
| `PasswordReset__ResetLinkTemplate` | `https://app.cliente.example/reset-password#token={token}` | Precisa conter `{token}`. Use fragmento (`#`) para o token não ir a logs de servidor nem ao `Referer`. |
| `Smtp__Host`, `Smtp__From` | `smtp.cliente.example`, `no-reply@cliente.example` | Remetente por cliente. |
| `Cors__AllowedOrigins__0..n` | `https://app.cliente.example` | Origens explícitas, sem curingas nem caminho. |

## Opcionais (padrões)

| Chave | Padrão | Uso |
| --- | --- | --- |
| `Jwt__AccessTokenMinutes` | `10` | 1 a 60. |
| `Jwt__ClockSkewSeconds` | `30` | Tolerância de relógio. |
| `Jwt__AdditionalPublicKeys__N__KeyId` / `__PublicKeyPath` | — | Chaves públicas extras publicadas no JWKS durante rotação. |
| `Session__IdleTimeoutMinutes` | `720` | Expiração por inatividade do refresh. |
| `Session__AbsoluteLifetimeMinutes` | `10080` | Prazo absoluto da sessão (7 dias). |
| `Session__RefreshReuseGraceSeconds` | `20` | Tolerância para perda de resposta (0 a 120). |
| `Lockout__MaxFailedAttempts` / `__FailureWindowMinutes` / `__LockoutMinutes` | `5` / `15` / `15` | Bloqueio por conta. |
| `Mfa__RequiredForAdministrators` | `true` | Exige TOTP para `identity-admin`. |
| `Mfa__Issuer` | `Identity` | Nome exibido no aplicativo autenticador. |
| `Mfa__ChallengeMinutes` / `__MaxAttempts` / `__AllowedTimeStepDrift` | `5` / `5` / `1` | Desafio de segundo fator. |
| `PasswordPolicy__MinLength` / `__MaxLength` | `12` / `128` | Contados em pontos de código Unicode. |
| `PasswordHashing__Iterations` | `210000` | Mínimo 100.000; aumentar provoca rehash no próximo login. |
| `PasswordReset__TokenMinutes` / `__ActivationTokenHours` | `15` / `72` | |
| `PasswordReset__ActivationLinkTemplate` | usa o de reset | Link de ativação de contas novas. |
| `Smtp__Port` / `__EnableSsl` / `__UserName` / `__Password` | `587` / `true` / — / — | |
| `Cookies__RefreshTokenName` / `__CsrfName` | `__Host-identity-refresh` / `__Host-identity-csrf` | `__Host-` exige `Path=/` e nenhum `Domain`. |
| `Cookies__SameSite` | `Strict` | `Strict` ou `Lax`; `None` é recusado. |
| `ReverseProxy__KnownProxies__N` / `__KnownNetworks__N` / `__ForwardLimit` | vazio / vazio / `1` | Só esses endereços podem enviar `X-Forwarded-For`/`X-Forwarded-Proto`. |
| `ServiceClients__Clients__N__Id` / `__SecretSha256` | — | Clientes de serviço da consulta de sessão (hash SHA-256 hex do segredo). |
| `InternalEndpoints__RequiredHost` | `*:8081` | Rotas `/internal` só respondem na porta interna. |
| `RateLimiting__Enabled` | `true` | |
| `RateLimiting__RedisFailureMode` | `FailClosed` | Modo padrão das políticas quando o Redis está indisponível: `FailClosed` (`503`) ou `FailOpen` (sem limite). `LocalFallback` foi removido e impede a inicialização. |
| `RateLimiting__Policies__<nome>__PermitLimit` / `__WindowSeconds` | ver abaixo | Políticas: `login` 10/60 s, `mfa` 10/60 s, `refresh` 60/60 s, `password-forgot` 5/900 s, `password-reset` 10/900 s, `password-change` 5/900 s (por usuário). |
| `RateLimiting__Policies__<nome>__RedisFailureMode` | `refresh`: `FailOpen`; demais: o modo padrão | `login` é sempre `FailClosed` (`FailOpen` impede a inicialização). |
| `Turnstile__Enabled` | `true` | Obrigatório em `Production`. |
| `Turnstile__TimeoutSeconds` / `__SiteverifyUrl` / `__AllowTestKeys` | `5` / URL oficial / `false` | `AllowTestKeys=true` só na stack local com as chaves de teste da Cloudflare. |
| `Localization__DefaultCulture` | `pt-BR` | Cultura padrão das respostas, da CLI e dos logs (`pt-BR` ou `en`). Veja [localization.md](localization.md). |
| `DataProtection__CertificatePath` / `__CertificatePassword` | — | PFX que cifra as chaves do Data Protection no banco. |
| `DataProtection__RequireCertificate` | `false` | Use `true` fora de desenvolvimento. |
| `OpenApi__Enabled` | `false` | Publica `/openapi/v1.json`. |
| `Database__VerifySchemaOnStartup` | `true` | A API recusa iniciar se faltar migration. |
| `Migrations__WaitTimeoutSeconds` / `__LockTimeoutSeconds` | `120` / `300` | Comando `migrate`. |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | — | Ativa o exportador OTLP de traces, métricas e logs. |
| `WellKnown__JwksUri` | derivado da requisição | Fixe quando o endereço público difere do interno. |

## Portas

| Porta | Conteúdo |
| --- | --- |
| `8080` | API pública (atrás do proxy HTTPS). |
| `8081` | Rotas internas (`/internal/sessions/validate`), alcançáveis só pela rede privada. O healthcheck do container consulta `http://127.0.0.1:8081/health/ready`; `/health/*` responde nas duas portas. |

## Docker Compose local

`.env.example` lista todas as variáveis do Compose com valores fictícios; `deploy/scripts/init-local.sh` cria o `.env` (modo 600) com segredos aleatórios e a pasta `secrets/` (fora do Git). O `.env` local usa `SQL_TRUST_SERVER_CERTIFICATE=True` porque o SQL Server do container tem certificado autoassinado; **em produção** use `False` com um certificado confiável no SQL Server.
