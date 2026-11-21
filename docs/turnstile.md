# Cloudflare Turnstile no login

O Turnstile adiciona um desafio anti-robô ao formulário de login. A tela obtém um token do widget e o envia em `turnstileToken`. A API confere o token na API Siteverify da Cloudflare **antes** de verificar as credenciais e **depois** de aplicar o rate limit do Redis, para que um atacante não use a API como amplificador de chamadas à Cloudflare.

O desafio vale só para `POST /api/auth/login`. O segundo fator (`/api/auth/login/mfa` e o cadastro do TOTP) continua usando apenas o `mfaToken` emitido pelo login.

## Contrato

```http
POST /api/auth/login
Content-Type: application/json
X-CSRF-TOKEN: <token de /api/auth/csrf>

{"email":"ana@cliente.example","password":"…","turnstileToken":"<valor de turnstile.getResponse()>"}
```

Ordem de processamento: rate limit (`login`, por IP) → CSRF → validação do corpo → Turnstile → credenciais e MFA.

| Situação | Status | `code` | O que o cliente faz |
| --- | --- | --- | --- |
| `turnstileToken` ausente, vazio ou com mais de 2048 caracteres | `400` | `invalid_request` (`fieldErrors[].field = "turnstileToken"`, `code` `required` ou `too_long`) | Renderiza o widget e envia o token. |
| Desafio recusado: token inválido, expirado, já usado (pela Cloudflare ou pela API), `hostname` ou `action` diferente do esperado | `400` | `turnstile_failed` | Chama `turnstile.reset()` e pede um novo desafio. |
| Não foi possível concluir a validação: timeout, falha de rede, HTTP diferente de 2xx, JSON inválido, `internal-error`, chave secreta inválida ou ausente, `bad-request`, Redis indisponível para registrar o token | `503` | `turnstile_unavailable` | Mostra erro temporário e permite tentar de novo com novo desafio. O login fica bloqueado. |
| Limite do Redis atingido | `429` | `rate_limited` + `Retry-After` | Aguarda o tempo indicado. A Cloudflare não é chamada. |
| Redis indisponível | `503` | `rate_limit_unavailable` + `Retry-After: 30` | Tenta de novo mais tarde. A Cloudflare não é chamada. |

O motivo detalhado (por exemplo `timeout-or-duplicate`, `hostname-mismatch`, `replayed`, `timeout`) só aparece no log e na métrica `identity.turnstile.verifications{outcome,reason}`. A resposta HTTP não revela qual verificação falhou.

### Reutilização do token

A Cloudflare informa que um token vale por 300 segundos e só deve ser validado uma vez, mas a recusa de reutilização é eventualmente consistente: duas validações quase simultâneas podem passar. Depois de um Siteverify bem-sucedido, a API grava `identity:<deployment>:turnstile:<sha256 do token>` no Redis com `SET NX` e validade de 10 minutos. Se a chave já existir, o login recebe `turnstile_failed` (`replayed` no log). O token nunca é guardado em claro.

### Chamada ao Siteverify

- `POST https://challenges.cloudflare.com/turnstile/v0/siteverify` com `application/x-www-form-urlencoded`: `secret`, `response`, `remoteip` (o IP do cliente já resolvido pela política de proxies confiáveis) e `idempotency_key` (GUID por validação).
- Timeout explícito de `Turnstile__TimeoutSeconds` (5 s por padrão), aplicado à requisição inteira. Não há nova tentativa automática: o login responde `503` e o usuário refaz o desafio.
- `success=true` só é aceito se `hostname` estiver em `Turnstile__ExpectedHostnames` e `action` for igual a `Turnstile__ExpectedAction` (quando configurados).

## Configuração

| Chave | Padrão | Observação |
| --- | --- | --- |
| `Turnstile__Enabled` | `true` | Obrigatório `true` em `Production`. Fora de produção pode ser desligado; aí o login aceita o contrato anterior, sem `turnstileToken`. |
| `Turnstile__SecretKey` ou `Turnstile__SecretKeyPath` | — | Chave secreta do widget. Prefira `SecretKeyPath` apontando para um segredo montado (`/run/secrets/turnstile_secret_key` no Compose). O arquivo é relido a cada validação, então a rotação não exige reinício. |
| `Turnstile__ExpectedAction` | `login` | Deve ser igual ao `action` configurado no widget. Obrigatório em `Production` com chave real. |
| `Turnstile__ExpectedHostnames__N` | — | Hostnames da página que renderiza o widget (por exemplo `app.cliente.example`). Obrigatório em `Production` com chave real. |
| `Turnstile__TimeoutSeconds` | `5` | 1 a 30. |
| `Turnstile__SiteverifyUrl` | URL oficial | HTTPS obrigatório em `Production`. Só mude para testes controlados. |
| `Turnstile__AllowTestKeys` | `false` | Permite as chaves de teste da Cloudflare em `Production`. Use só na stack local. |
| `ConnectionStrings__Redis` | — | Obrigatória com o Turnstile ligado (registro de tokens já usados). |

A API recusa iniciar com configuração inválida e registra só a chave de configuração com problema, nunca o valor. A chave secreta, o token e as credenciais não aparecem em logs, traces nem na auditoria (teste `Secret_and_tokens_never_reach_the_logs` e verificação dos logs da stack em `resilience_test.py`).

## Homologação e produção

1. No painel da Cloudflare, abra **Turnstile** e crie um widget por ambiente.
2. Cadastre o hostname da página que renderiza o formulário de login. Se a tela estiver em `app.cliente.example` e a API em `auth.cliente.example`, cadastre `app.cliente.example` e use o mesmo valor em `Turnstile__ExpectedHostnames__0`.
3. Configure o widget com `action: "login"` e mantenha `Turnstile__ExpectedAction=login`.
4. Publique a **sitekey** na configuração pública da tela de login.
5. Guarde a **secret key** no gerenciador de segredos do ambiente da API e monte-a como arquivo (`Turnstile__SecretKeyPath`). Não a coloque no Git, no frontend nem em variáveis registradas em log.
6. Libere a saída HTTPS da API para `challenges.cloudflare.com`. Se o frontend aplicar CSP, permita `script-src` e `frame-src` para `https://challenges.cloudflare.com` (veja a política da aplicação de exemplo).
7. Valide em homologação o hostname e a ação devolvidos pelo Siteverify antes de liberar o ambiente.

O Turnstile funciona com o HTTPS já existente e não exige túnel, mudança de DNS nem publicação da API. Para publicar a API por túnel, consulte [Cloudflare Tunnel](cloudflare.md).

## Cliente web

A aplicação de exemplo (`samples/Identity.Sample.ConsumerApi/wwwroot`) demonstra o fluxo completo e é servida pelo mesmo HTTPS da API em `https://localhost:8443/sample/` quando a stack sobe com `--profile sample`:

1. Carrega `https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit&onload=…` e renderiza o widget com `sitekey` e `action: "login"` lidos de `/sample/demo-config`.
2. Habilita o botão de login só depois do `callback` do widget.
3. Envia `turnstileToken = turnstile.getResponse(widgetId)` com `X-CSRF-TOKEN` e `credentials: "include"`.
4. Chama `turnstile.reset(widgetId)` depois de **qualquer** resposta, porque o token é de uso único.
5. Segue com `mfa_required` (código TOTP) ou `mfa_enrollment_required` (cadastro do TOTP) sem novo desafio.

## Teste local

`deploy/scripts/init-local.sh` grava em `secrets/turnstile-secret-key` a chave secreta oficial de teste que sempre aprova (`1x0000000000000000000000000000000AA`) e define no `.env` a sitekey de teste `1x00000000000000000000AA` e `TURNSTILE_ALLOW_TEST_KEYS=true`. Essas chaves funcionam em `localhost` e usam o Siteverify real.

| Chave de teste | Comportamento |
| --- | --- |
| sitekey `1x00000000000000000000AA` | widget visível que sempre aprova e gera o token `XXXX.DUMMY.TOKEN.XXXX` |
| secret `1x0000000000000000000000000000000AA` | aprova qualquer token não vazio (`metadata.result_with_testing_key: true`) |
| secret `2x0000000000000000000000000000000AA` | sempre recusa (`invalid-input-response`) |
| secret `3x0000000000000000000000000000000AA` | sempre responde `timeout-or-duplicate` (token já usado) |

Com uma chave secreta de teste, o Siteverify devolve sempre `hostname=example.com` e omite `action`. Por isso, **somente com as chaves de teste**, a API não confere `hostname`, `action` nem a reutilização local do token (o token de teste é sempre o mesmo) e registra um aviso na inicialização. Essas conferências são cobertas pelos testes de integração com respostas controladas (`TurnstileTests`) e devem ser validadas com chaves reais em homologação.

## Referências

- [Validação no servidor](https://developers.cloudflare.com/turnstile/get-started/server-side-validation/)
- [Testes e chaves de teste](https://developers.cloudflare.com/turnstile/troubleshooting/testing/)
- [Renderização no cliente](https://developers.cloudflare.com/turnstile/get-started/client-side-rendering/)
- [Política de segurança de conteúdo](https://developers.cloudflare.com/turnstile/reference/content-security-policy/)
