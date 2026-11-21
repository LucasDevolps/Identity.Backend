# Identity.Backend

Microsserviço reutilizável de autenticação em **.NET 11**, **ASP.NET Core**, **EF Core** e **SQL Server**. Gerencia identidade, credenciais e sessões; os sistemas consumidores validam o JWT localmente e mantêm seus próprios vínculos (empresa, unidade, operação) usando o identificador estável do usuário (`sub`).

Modelo de implantação: **uma instância e um banco por cliente**, todos com a mesma imagem Docker e configuração por ambiente.

| Recurso | Implementação |
| --- | --- |
| Login | e-mail + senha + Cloudflare Turnstile, resposta genérica, hash fictício para conta inexistente, bloqueio temporário por conta |
| Senhas | `PasswordHasher` do ASP.NET Core Identity (PBKDF2-HMAC-SHA512, 210.000 iterações por padrão, rehash no login) |
| MFA | TOTP (RFC 6238) + 10 códigos de recuperação de uso único; obrigatório para administradores por configuração |
| Access token | JWT `at+jwt` assinado com chave assimétrica (ES256 ou RS256), `kid`, vida curta (10 min), JWKS público |
| Sessões | persistidas no SQL Server; refresh token opaco (hash SHA-256), rotação atômica, expiração por inatividade e absoluta, detecção de reuso |
| Navegador | refresh em cookie `__Host-` `HttpOnly`/`Secure`/`SameSite=Strict`, antiforgery, CORS explícito, `Cache-Control: no-store` |
| Recuperação | token aleatório de 256 bits, 15 min, uso único, hash no banco, revoga sessões; e-mail via SMTP configurável |
| Administração | criação de usuários sem senha (ativação por e-mail), desativação com revogação das sessões, primeiro admin por CLI |
| Escala | rate limiting atômico com contador compartilhado no Redis (sem contador local), Data Protection compartilhado no SQL Server e cifrado com certificado |
| Idiomas | `pt-BR` (padrão) e `en` por `Accept-Language`, com `.resx`; códigos de erro estáveis |
| Validação | FluentValidation antes dos casos de uso, `fieldErrors` com código e mensagem localizada |
| Operação | health checks de liveness/readiness, logs JSON estruturados, métricas e traces OpenTelemetry, migrations automáticas |

OpenID Connect, OAuth como servidor de autorização, login social e SSO ficam para uma fase futura. O fluxo é próprio e **não** se apresenta como OAuth 2.0/OIDC.

## Subir localmente

Pré-requisitos: Docker com Compose v2, `openssl` e `python3` (para o script de inicialização e o smoke test).

```bash
bash deploy/scripts/init-local.sh          # cria .env com segredos aleatórios e secrets/ (chave ES256, certificado do Data Protection, chave de teste do Turnstile)
docker compose up -d --build               # SQL Server → provisionamento → migrations → API → proxy HTTPS
docker compose --profile sample up -d      # opcional: API consumidora e página de login de exemplo (Turnstile) em https://localhost:8443/sample/
```

Endereços locais (somente em `127.0.0.1`):

| Serviço | URL |
| --- | --- |
| API (HTTPS via Caddy, CA local) | `https://localhost:8443` |
| Caixa de e-mail local (Mailpit) | `http://127.0.0.1:8025` |
| Página de login de exemplo (Turnstile com chaves de teste, MFA, chamada à API consumidora) | `https://localhost:8443/sample/` |
| API consumidora de exemplo | `http://127.0.0.1:8090` |

SQL Server e Redis ficam só na rede interna `backend` do Compose, sem porta publicada.

Primeiro administrador (não existe senha padrão; o link de ativação chega ao Mailpit):

```bash
docker compose exec identity-api dotnet Identity.Api.dll bootstrap-admin --email admin@cliente.example --display-name "Administrador"
```

Detalhes em [docs/deployment.md](docs/deployment.md#primeiro-administrador).

Smoke test ponta a ponta contra a stack em execução:

```bash
docker compose exec -T proxy cat /data/caddy/pki/authorities/local/root.crt > /tmp/caddy-root.crt
python3 deploy/scripts/smoke_test.py --cafile /tmp/caddy-root.crt --state-file /tmp/identity-smoke.json
```

Duas réplicas, rate limit compartilhado, Redis fora do ar e Turnstile com o Siteverify real: [docs/testing.md](docs/testing.md#validação-da-stack-por-https).

## Testes e cobertura

```bash
dotnet build Identity.slnx
bash scripts/coverage.sh        # unidade + integração (SQL Server e Redis reais via Testcontainers) + relatório em coverage-report/
```

A CI falha abaixo de **90% de cobertura de linhas** e publica o relatório HTML/Cobertura e os TRX como artefatos. Veja [docs/testing.md](docs/testing.md) para os números medidos e as exclusões.

## Estrutura

```text
src/Identity.Domain          agregados User e Session, tokens de recuperação, desafios MFA, auditoria (sem dependências)
src/Identity.Application     comandos e consultas (CQRS), portas, política de senha, TOTP, códigos de recuperação
src/Identity.Infrastructure  EF Core/SQL Server, migrations, JWT, Data Protection, SMTP, Redis, telemetria
src/Identity.Api             endpoints HTTP, autenticação, CSRF, CORS, health, CLI (migrate, bootstrap-admin, healthcheck)
samples/Identity.Sample.ConsumerApi  API consumidora: validação local do JWT + confirmação de sessão para operação sensível
tests/                       xUnit v3: unidade e integração
deploy/                      Dockerfiles, provisionamento SQL, Caddy, scripts
docs/                        arquitetura, configuração, implantação, segurança, integração, testes, Cloudflare
```

## Documentação

- [Arquitetura e decisões](docs/architecture.md)
- [Configuração por ambiente](docs/configuration.md)
- [Implantação, banco por cliente, migrations, primeiro acesso e rotação de chaves](docs/deployment.md)
- [Segurança: fluxos, cookies, CSRF, CORS, contrato do cliente web](docs/security.md)
- [Integração de uma nova API consumidora](docs/integration.md)
- [Testes e cobertura](docs/testing.md)
- [Cloudflare Turnstile no login](docs/turnstile.md)
- [Idiomas (pt-BR e en)](docs/localization.md)
- [Mudanças para clientes e operadores](docs/client-changes.md)
- [Cloudflare Tunnel (opcional, custo zero)](docs/cloudflare.md)

## Referência

Comportamentos e cenários de teste foram reaproveitados do repositório local `Desbravadores.Backend` (projeto Almirante), branch `feature/199-despesas-mes`, commit `9a0627d23e9e0e3169a0485f0e598de91aa7733d` (20/11/2026): sessões persistidas com refresh rotativo e revogação, resposta genérica com hash fictício, bloqueio atômico por conta, rehash no login, cookies `__Host-` com antiforgery, `no-store` nas rotas de autenticação, validação estrita do JWT e testes de ausência de segredos em logs. Modelos, contratos, cargos, dados pessoais, recuperação presencial, configuração e segredos do projeto original **não** foram trazidos.
