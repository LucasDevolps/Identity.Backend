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
| `Identity.UnitTests` (124) | invariantes de `User` e `Session` (bloqueio, carimbo de segurança, rotação, tolerância, reuso, ociosidade, prazo absoluto), tokens de recuperação e desafios MFA, TOTP com os vetores da RFC 6238, Base32 (RFC 4648), tokens opacos, códigos de recuperação, política de senha, chaves ES256/RS256 e validação de configuração JWT, emissão e validação do access token (expirado, issuer/audience errados, chave não publicada, sem assinatura, `typ` errado), hashing com rehash, rate limit em memória, fila de e-mail. |
| `Identity.IntegrationTests` (104) | API real (`WebApplicationFactory`) sobre SQL Server real: login, enumeração, bloqueio (inclusive 12 falhas paralelas), rehash, CSRF, MFA (cadastro, replay de código, tentativas, expiração, códigos de recuperação, cadastro obrigatório do administrador), recuperação de senha (uso único, expiração, invalidação, política), refresh (rotação, perda de resposta, reuso, 8 refreshes paralelos, refresh concorrente com logout, ociosidade, prazo absoluto), logout e logout geral, troca de senha, desativação com revogação, corrida entre administradores, auditoria, ausência de segredos em logs/traces/auditoria, migrations (banco vazio, banco migrado, três migrators concorrentes, atualização a partir do schema anterior, CLI, API recusando schema desatualizado), script de provisionamento com logins de menor privilégio, rate limiting com **duas instâncias compartilhando o mesmo Redis**, Redis indisponível nos três modos, Data Protection compartilhado entre réplicas e isolado entre implantações, proxies confiáveis, CORS, cabeçalhos, JWKS, consulta de sessão por cliente de serviço, envio SMTP real (Mailpit), API consumidora (token válido, issuer/audience errados, chave não publicada, expirado, sessão revogada numa operação sensível, identidade fora do ar). |

Além disso, `deploy/scripts/smoke_test.py` exercita a stack real do Docker Compose por HTTPS (bootstrap do administrador com e-mail no Mailpit, MFA, criação e ativação de usuário, refresh, consumidor, revogação, recuperação de senha). A CI roda esse smoke test com banco vazio e depois recria migrator e API sobre o banco já migrado.

## Exclusões da cobertura

| Exclusão | Justificativa |
| --- | --- |
| `**/Persistence/Migrations/*.cs` | Código gerado pelo `dotnet ef migrations add` (migrations e `ModelSnapshot`). O mesmo glob está marcado como `generated_code` no `.editorconfig`. As migrations são exercitadas pelos testes de migração, mas não são código escrito à mão. |
| `[Identity.*Tests]*` | Assemblies de teste. |
| `GeneratedCodeAttribute`, `CompilerGeneratedAttribute` | Código emitido pelo compilador e por geradores (por exemplo, `GeneratedRegex`). |

Nenhum código de produção escrito à mão foi excluído. A API consumidora de exemplo está incluída na medição.

## Números medidos (20/11/2026, WSL Ubuntu, Docker 29.1, SDK 11.0.100)

| Métrica | Valor |
| --- | --- |
| Testes | 228 (124 de unidade + 104 de integração), 0 falhas |
| Cobertura de linhas | **96,9%** local (2.958 linhas cobertas); 97,7% na CI em Release |
| Cobertura de branches | **87,6%** local (680 de 776); 87,4% na CI |
| Cobertura de métodos | 99,1% |
| Por assembly (linhas) | Domain 100%, Application 97,6%, Infrastructure 96,2%, Api 95,0%, Sample.ConsumerApi 97,8% |
