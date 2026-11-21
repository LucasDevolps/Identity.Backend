# Mudanças para clientes e operadores

Mudanças desta entrega (idiomas, FluentValidation, rate limit só no Redis e Cloudflare Turnstile) em relação ao commit `a64fd79`. Rotas, nomes de campos existentes, códigos de erro existentes e o formato das respostas de sucesso não mudaram.

## Clientes HTTP

| Mudança | Impacto | Ação |
| --- | --- | --- |
| `POST /api/auth/login` exige `turnstileToken` | **Quebra** clientes que não enviam o token quando `Turnstile__Enabled=true` (obrigatório em produção). Sem o campo: `400 invalid_request` com `fieldErrors[].field = "turnstileToken"`. | Renderizar o widget e enviar o token. Veja [turnstile.md](turnstile.md). |
| Novos códigos no login | `400 turnstile_failed` (desafio recusado, expirado ou reutilizado) e `503 turnstile_unavailable` (validação não concluída). | Resetar o widget e pedir novo desafio; tratar `503` como erro temporário. |
| Redis indisponível no login | Antes o contador caía para memória local. Agora o login responde `503 rate_limit_unavailable` com `Retry-After: 30`. | Tratar como erro temporário. |
| Mensagens localizadas | `title` e mensagens passam a vir em `pt-BR` por padrão (antes, alguns títulos eram fixos em inglês, como `Invalid credentials.`). `en` com `Accept-Language: en`. | Não comparar textos; usar `code`. Enviar `Accept-Language` se quiser inglês. Veja [localization.md](localization.md). |
| `Content-Language` | Toda resposta informa a cultura usada. | Opcional. |
| Validação com FluentValidation | O `400 invalid_request` mantém `code` e `errors` (lista de campos) e ganha `fieldErrors`: `[{field, code, message}]`, com `code` estável (`required`, `too_long`, `invalid_email`, `exactly_one_required`). Erros de política de senha (`password_policy`) também ganham `fieldErrors` com os códigos já existentes (`password_too_short` …). | Opcional: exibir `fieldErrors[].message` ao lado do campo. |
| Ordem das verificações | A validação de formato roda antes da operação: um corpo inválido não conta tentativa de login nem chama a Cloudflare. | Nenhuma. |

## Operadores

| Mudança | Ação |
| --- | --- |
| `RateLimiting__RedisFailureMode=LocalFallback` foi removido | A API recusa iniciar com esse valor. Use `FailClosed` (novo padrão) ou `FailOpen`. O `init-local.sh` troca o valor em `.env` antigos. |
| `RateLimiting__PartitionKey` | Obrigatória em `Production`, mínimo de 32 caracteres. Chave do HMAC que transforma IP e usuário em partições no Redis; todas as réplicas de uma implantação precisam da mesma chave. |
| `ConnectionStrings__Redis` | Obrigatória sempre que o rate limit ou o Turnstile estiverem ligados (em qualquer ambiente). |
| Modo de falha por política | `RateLimiting__Policies__<nome>__RedisFailureMode`. Padrões: `login` sempre `FailClosed` (não aceita `FailOpen`), `refresh` `FailOpen`, demais `FailClosed`. Veja [deployment.md](deployment.md#redis-indisponível). |
| Turnstile | `Turnstile__*` e o segredo `turnstile_secret_key`. Obrigatório em `Production`. Veja [turnstile.md](turnstile.md#configuração). |
| Saída HTTPS | A API precisa alcançar `https://challenges.cloudflare.com`. |
| Readiness | `/health/ready` fica `Degraded` (HTTP 200) com o Redis fora do ar, porque refresh, `/me`, logout e JWKS continuam funcionando; o login responde `503`. |
| Métrica nova | `identity.turnstile.verifications{outcome,reason}`. |
| Idioma do operador | `Localization__DefaultCulture` (padrão `pt-BR`) define a cultura padrão das respostas, da CLI e dos logs. `bootstrap-admin --culture en` escolhe o idioma do e-mail do primeiro administrador. |
| Imagens Docker | Os Dockerfiles passam a copiar `Directory.Build.targets`, necessário para gerar as classes dos `.resx`. |
