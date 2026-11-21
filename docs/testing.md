# Testes e cobertura

## Como executar

Pré-requisitos: SDK .NET 11.0.100 (fixado em `global.json`, que também seleciona o Microsoft Testing Platform) e Docker em execução (Testcontainers sobe SQL Server 2022 e Redis 8.2 reais).

```bash
dotnet build Identity.slnx
dotnet test --project tests/Identity.UnitTests --no-build
dotnet test --project tests/Identity.IntegrationTests --no-build
bash scripts/coverage.sh          # as duas suítes com coverlet + ReportGenerator, falha abaixo de 90% de linhas
```

O relatório fica em `coverage-report/` (`index.html`, `Cobertura.xml`, `Summary.txt`, `Summary.json`, `SummaryGithub.md`) e os resultados em `TestResults/**/*.trx`. A CI publica os dois como artefatos (`coverage-report` e `test-results`).

## O que é coberto

| Suíte | Conteúdo |
| --- | --- |
| `Identity.UnitTests` (176) | \1 |
| `Identity.IntegrationTests` (138) | API real (`WebApplicationFactory`) sobre SQL Server real: login, enumeração, bloqueio (inclusive 12 falhas paralelas), rehash, CSRF, MFA (cadastro, replay de código, tentativas, expiração, códigos de recuperação, cadastro obrigatório do administrador), recuperação de senha (uso único, expiração, invalidação, política), refresh (rotação, perda de resposta, reuso, 8 refreshes paralelos, refresh concorrente com logout, ociosidade, prazo absoluto), logout e logout geral, troca de senha, desativação com revogação, corrida entre administradores, auditoria, ausência de segredos em logs/traces/auditoria, migrations (banco vazio, banco migrado, três migrators concorrentes, atualização a partir do schema anterior, CLI, API recusando schema desatualizado), script de provisionamento com logins de menor privilégio, rate limiting com **duas instâncias compartilhando o mesmo Redis** (sequencial e 40 requisições concorrentes), cabeçalhos de IP forjados, partição pelo IP repassado pelo proxy confiável, chaves do Redis sem IP nem e-mail, liberação após a janela, Redis indisponível (`503` no login, `refresh` em `FailOpen`, rotas de senha em `FailClosed`, modo por política, `LocalFallback` recusado), Turnstile com Siteverify controlado (token válido, ausente, recusado, expirado, reutilizado inclusive em paralelo, `hostname` e `action` errados, chave secreta inválida, `internal-error`, HTTP 500, resposta inválida, falha de rede e timeout, rate limit antes da Cloudflare, MFA sem novo desafio, segredo e token fora dos logs), localização ponta a ponta, contrato de validação, página de login de exemplo, Data Protection compartilhado entre réplicas e isolado entre implantações, proxies confiáveis, CORS, cabeçalhos, JWKS, consulta de sessão por cliente de serviço, envio SMTP real (Mailpit), API consumidora (token válido, issuer/audience errados, chave não publicada, expirado, sessão revogada numa operação sensível, identidade fora do ar). |

## Validação da stack por HTTPS

Dois scripts exercitam a stack real do Docker Compose (SQL Server, Redis, Mailpit, Caddy com HTTPS, duas réplicas da API e a aplicação de exemplo). A CI roda os dois no job `compose`.

- `deploy/scripts/smoke_test.py`: bootstrap do administrador pela CLI com e-mail no Mailpit e ativação, login com Turnstile (Siteverify real com as chaves de teste), login sem token, cadastro e uso do MFA, criação e ativação de usuário, `/me`, refresh com rotação, mesma resposta para senha errada e conta inexistente, o mesmo `code` em `pt-BR`/`en` com mensagens distintas, cultura padrão e fallback de idioma não suportado, consumidor (validação local e confirmação de sessão), página de exemplo e `demo-config` pelo HTTPS do Caddy, `logout-all`, recuperação de senha, logout com refresh recusado depois, e-mail de recuperação em inglês, login do administrador com TOTP.
- `deploy/scripts/resilience_test.py`: limite de login somado entre as réplicas (portas 8444 e 8445), `429` com `Retry-After`, cabeçalhos `X-Forwarded-For`/`X-Real-IP`/`Forwarded` forjados sem efeito, liberação após a janela, 30 logins concorrentes nas duas réplicas, Redis parado (`503` localizado no login, refresh e `/me` funcionando, `forgot` em `503`, readiness 200) e religado, Turnstile recusado pelo Siteverify real com as chaves de teste `2x` (`invalid-input-response`) e `3x` (`timeout-or-duplicate`), Siteverify inacessível (`503` em ~2 s) e ausência de segredos, token e senhas nos logs.

```bash
bash deploy/scripts/init-local.sh
# ambiente isolado: outro nome de projeto (volumes próprios) e outra sub-rede
sed -i 's/^COMPOSE_PROJECT_NAME=.*/COMPOSE_PROJECT_NAME=identity-validacao/; s/^EDGE_SUBNET_PREFIX=.*/EDGE_SUBNET_PREFIX=10.89.241/' .env
export COMPOSE_FILE=compose.yaml:compose.replicas.yaml
docker compose --profile sample up -d --build
bash deploy/scripts/wait-healthy.sh identity-api 300 && bash deploy/scripts/wait-healthy.sh identity-api-2 300
docker compose logs migrator | grep "aplicada"
docker compose exec -T proxy cat /data/caddy/pki/authorities/local/root.crt > /tmp/caddy-root.crt
python3 deploy/scripts/smoke_test.py --cafile /tmp/caddy-root.crt --state-file /tmp/identity-smoke.json
docker compose up -d --force-recreate migrator identity-api identity-api-2   # reinício com o banco já migrado
python3 deploy/scripts/resilience_test.py --cafile /tmp/caddy-root.crt --state-file /tmp/identity-smoke.json
docker compose --profile sample down -v   # remove só os volumes do projeto identity-validacao
```

O arquivo de estado guarda as credenciais descartáveis criadas pelo smoke test (modo 600) para o teste de resiliência.

## Exclusões da cobertura

| Exclusão | Justificativa |
| --- | --- |
| `**/Persistence/Migrations/*.cs` | Código gerado pelo `dotnet ef migrations add` (migrations e `ModelSnapshot`). O mesmo glob está marcado como `generated_code` no `.editorconfig`. As migrations são exercitadas pelos testes de migração, mas não são código escrito à mão. |
| `[Identity.*Tests]*` | Assemblies de teste. |
| `GeneratedCodeAttribute`, `CompilerGeneratedAttribute` | Código emitido pelo compilador e por geradores (por exemplo, `GeneratedRegex`). |

Nenhum código de produção escrito à mão foi excluído. A API consumidora de exemplo está incluída na medição.

## Números medidos (21/11/2026, WSL Ubuntu, Docker 29.1, SDK 11.0.100, Release)

| Métrica | Valor |
| --- | --- |
| Testes | 314 (176 de unidade + 138 de integração), 0 falhas |
| Cobertura de linhas | **97,4%** (2.836 de 2.911 linhas) |
| Cobertura de branches | 85,6% (796 de 929) |
| Cobertura de métodos | 99,5% |
| Por assembly (linhas) | Domain 100%, Application 98,1%, Infrastructure 97,0%, Api 95,8%, Sample.ConsumerApi 99,0% |
