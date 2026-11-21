# Segurança

## Endpoints

| Método e rota | Autenticação | CSRF | Rate limit |
| --- | --- | --- | --- |
| `GET /api/auth/csrf` | anônimo | — | — |
| `POST /api/auth/login` | anônimo + Turnstile (`turnstileToken`) | sim | `login` por IP, antes do Turnstile |
| `POST /api/auth/login/mfa` | `mfaToken` | sim | `mfa` por IP |
| `POST /api/auth/login/mfa/enrollment` e `/confirm` | `mfaToken` | sim | `mfa` por IP |
| `POST /api/auth/refresh` | cookie de refresh | sim | `refresh` por IP |
| `POST /api/auth/logout` | cookie de refresh | sim | — |
| `POST /api/auth/logout-all` | Bearer | — | — |
| `GET /api/auth/me` | Bearer | — | — |
| `POST /api/auth/password/change` | Bearer | — | `password-change` por usuário |
| `POST /api/auth/password/forgot` | anônimo | — | `password-forgot` por IP |
| `POST /api/auth/password/reset` | token do e-mail | — | `password-reset` por IP |
| `POST /api/account/mfa/totp/setup`, `/totp/confirm`, `/disable`, `/recovery-codes` | Bearer | — | `mfa` por usuário |
| `GET/POST /api/admin/users…` | Bearer, role `identity-admin` e `amr` com `mfa` | — | — |
| `POST /internal/sessions/validate` | Basic de cliente de serviço, porta 8081 | — | — |
| `GET /.well-known/jwks.json`, `/.well-known/identity-configuration` | anônimo | — | — |

CSRF só nas rotas que usam o cookie de refresh. As rotas com Bearer não leem cookies.

Ordem dos filtros em cada rota: rate limit → CSRF → validação do corpo (FluentValidation, `ValidateAsync` com o `CancellationToken` da requisição) → Turnstile (só no login) → caso de uso. Os validators (`src/Identity.Api/Validation`) cuidam de obrigatoriedade, tamanho, formato de e-mail e dependência entre campos (exatamente um entre `code` e `recoveryCode`). Regras que dependem de estado (credenciais, MFA, autorização, revogação, política de senha com o e-mail do usuário) ficam nos handlers e no domínio. Um corpo inválido recebe `400 invalid_request` com `errors` (campos) e `fieldErrors` (`field`, `code`, `message` localizada) e não chega ao caso de uso.

### Rate limit

Contadores de janela fixa no Redis, compartilhados por todas as réplicas de uma implantação. Cada requisição executa um script Lua (`INCR` + `PEXPIRE` + `PTTL`) que incrementa o contador e define a expiração de forma atômica, então réplicas concorrentes nunca ultrapassam o limite. A chave é `identity:<Deployment__Id>:rl:<política>:<ip ou u>:<HMAC-SHA256>`: o IP (já resolvido pela política de proxies confiáveis) ou o id do usuário passa por HMAC com `RateLimiting__PartitionKey`, sem e-mail, token nem IP em claro. Limite atingido: `429 rate_limited` com `Retry-After` igual ao tempo restante da janela. Um cliente não escolhe a própria partição: `X-Forwarded-For` só vale quando a conexão vem de `ReverseProxy__KnownProxies` (teste `Client_cannot_pick_its_partition_with_forwarding_headers` e `resilience_test.py` pelo Caddy). Comportamento com o Redis fora do ar em [deployment.md](deployment.md#redis-indisponível).

## Credenciais

- **Desafio anti-robô.** O login exige um token do Cloudflare Turnstile, conferido no Siteverify depois do rate limit e antes das credenciais. Desafio recusado: `400 turnstile_failed`; validação impossível: `503 turnstile_unavailable`. Detalhes em [turnstile.md](turnstile.md).
- **Respostas genéricas.** Conta inexistente, senha errada, conta bloqueada, conta desativada e conta sem senha recebem o mesmo `401` com `code` `invalid_credentials` (título localizado, por exemplo `{"title":"Credenciais inválidas.","code":"invalid_credentials"}`). Para conta inexistente a API verifica um hash fictício com os mesmos parâmetros, para o custo do PBKDF2 não denunciar contas.
- **Bloqueio por conta.** `Lockout__MaxFailedAttempts` falhas dentro de `FailureWindowMinutes` bloqueiam por `LockoutMinutes`, inclusive para a senha correta, sem `Retry-After` e sem revelar o bloqueio. Expira sozinho; falhas durante o bloqueio não o prolongam. Risco residual: quem conhece um e-mail pode bloqueá-lo de propósito; o rate limit por IP reduz esse abuso.
- **Hash.** `PasswordHasher<TUser>` em modo IdentityV3, `PasswordHashing__Iterations` explícito; hashes mais fracos são regravados no login (`SuccessRehashNeeded`).
- **Política.** 12 a 128 pontos de código, ao menos 4 caracteres distintos, sem senhas comuns da lista local e sem a parte local do e-mail. Login não aplica a política (credenciais antigas continuam válidas).
- **Recuperação.** `forgot` responde sempre `202` com a mesma mensagem. Para conta ativa: apaga tokens pendentes, gera 32 bytes aleatórios, guarda o SHA-256 e envia o link montado a partir de `PasswordReset__ResetLinkTemplate`. O token vale 15 min, uma vez, e deixa de valer se a senha mudar por outro caminho. `reset` troca a senha, revoga todas as sessões e avisa o titular por e-mail. Token inválido, expirado, usado ou obsoleto: `400 invalid_token` genérico. Uma violação da política não consome o token.

## MFA

- TOTP RFC 6238 (SHA-1, 6 dígitos, 30 s, tolerância de ±1 passo), segredo de 160 bits protegido pelo Data Protection (`Identity.Mfa.TotpSecret.v1`) antes de ir ao banco.
- O mesmo passo TOTP nunca é aceito duas vezes (`LastTotpTimeStep`).
- 10 códigos de recuperação de 80 bits, exibidos uma única vez, guardados como SHA-256 com sal individual; cada um vale uma vez.
- O desafio (`mfaToken`) é opaco, guardado como hash, vale 5 min e no máximo 5 tentativas.
- Com `Mfa__RequiredForAdministrators=true`, administrador sem MFA só recebe um desafio de cadastro; a política de administração exige `amr` com `mfa` no token, e o administrador não pode desligar o MFA (`403`).
- Desligar o MFA (usuário comum) exige senha e código e revoga todas as sessões.

## Tokens

- **Access token**: JWT `typ=at+jwt`, ES256 (EC P-256) ou RS256 (RSA ≥ 2048), `kid`, `iss`, `aud`, `sub` (GUID estável), `sid`, `jti`, `amr`, `iat`, `nbf`, `exp` e `role=identity-admin` só para administradores. Sem nome nem e-mail. Vida padrão de 10 min, nunca além do prazo absoluto da sessão.
- Validação no serviço e no exemplo consumidor: assinatura, algoritmo permitido (lista explícita), issuer, audience, expiração com 30 s de tolerância, `typ` e tamanho máximo de 8 KB. No próprio serviço, cada requisição autenticada também confere no banco se a sessão continua válida.
- **Refresh token**: 32 bytes aleatórios em Base64URL, guardado só como SHA-256, rotação a cada uso, expiração por inatividade e prazo absoluto, detecção de reuso com revogação da sessão (ver [architecture.md](architecture.md#perda-de-resposta-durante-a-renovação)).

## Navegador: cookies, CSRF, CORS e `SameSite`

- Cookie de refresh `__Host-identity-refresh`: `HttpOnly`, `Secure`, `SameSite=Strict`, `Path=/`, sem `Domain`. Cookie antiforgery `__Host-identity-csrf` com as mesmas propriedades.
- Antiforgery do ASP.NET Core com o cabeçalho `X-CSRF-TOKEN` em login, MFA, refresh e logout. As chaves são compartilhadas entre réplicas (Data Protection no banco).
- CORS: origens explícitas de `Cors__AllowedOrigins`, `AllowCredentials`, métodos `GET/POST`, cabeçalhos `Content-Type`, `Authorization`, `X-CSRF-TOKEN`.
- `Cache-Control: no-store` em todas as respostas fora de `/.well-known`, inclusive erros. Também `X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, CSP `default-src 'none'` e HSTS em HTTPS fora de `localhost`.

### Topologia de domínios suportada

| Topologia | Suporte |
| --- | --- |
| Mesmo site: `app.cliente.example` (front) e `auth.cliente.example` (serviço) | **Suportada** com `SameSite=Strict`: requisições entre subdomínios do mesmo domínio registrável são *same-site*, então os cookies vão com `credentials: "include"`. |
| Mesma origem via proxy (`app.cliente.example/auth/*` → serviço) | **Suportada**. |
| Sites diferentes (`app.outrodominio.com` → `auth.cliente.example`) | **Não suportada**: exigiria `SameSite=None` (recusado pela configuração) e navegadores bloqueiam cookies de terceiros. Use um subdomínio do mesmo domínio ou um proxy na mesma origem. |
| `Lax` | Permitido por configuração quando um fluxo de navegação de topo precisar do cookie; mantenha `Strict` se não houver esse caso. |

### Contrato de armazenamento no cliente web

1. `GET /api/auth/csrf` com `credentials: "include"`; guarde `csrfToken` **só em memória**.
2. Renderize o widget do Turnstile e envie `POST /api/auth/login` com `{email, password, turnstileToken}`, `X-CSRF-TOKEN` e `credentials: "include"`, **sem** `Authorization`. Chame `turnstile.reset()` depois de qualquer resposta. O refresh fica no cookie `HttpOnly` (inacessível ao JavaScript). Guarde o `accessToken` **só em memória** (nunca `localStorage`, `sessionStorage` ou IndexedDB).
3. Obtenha o perfil em `GET /api/auth/me`; não reconstrua o perfil decodificando o JWT.
4. Após recarregar a página: novo `csrf`, `POST /api/auth/refresh`, depois `/me`.
5. `401` em `refresh`: limpe o estado e mande para o login. `401` em outra rota: tente uma renovação; se ela falhar, login. `403`: sem permissão, sem encerrar a sessão. `429`: respeite `Retry-After`. `400 turnstile_failed`: novo desafio. `503` (`rate_limit_unavailable` ou `turnstile_unavailable`): erro temporário. Trate erros pelo `code`; os textos dependem de `Accept-Language` ([localization.md](localization.md)).

### Uma única renovação em andamento, inclusive entre abas

- Na aba: mantenha uma única `Promise` de refresh; requisições que recebem `401` aguardam essa mesma promessa e repetem uma vez.
- Entre abas: envolva o refresh em `navigator.locks.request("identity-refresh", …)` (Web Locks API). Ao obter a trava, verifique se outra aba já renovou há poucos segundos (avisada por `BroadcastChannel("identity")`) antes de chamar a API; depois de renovar, publique no canal apenas o evento `refreshed` e o `expiresAt` (nunca o token). As outras abas, ao receber o evento, fazem o próprio refresh quando precisarem; o cookie já foi atualizado pelo navegador.
- Renove alguns segundos antes de `expiresAt` e não repita automaticamente escritas que talvez tenham sido executadas.
- O servidor tolera a perda de uma resposta e duas abas na mesma janela (`RefreshReuseGraceSeconds`). Fora dela, o reuso revoga a sessão e o cliente precisa pedir novo login.
- Situações que exigem novo login: inatividade maior que `Session__IdleTimeoutMinutes`, prazo absoluto, logout (inclusive de todas as sessões), troca ou recuperação de senha, desligamento do MFA, desativação da conta, revogação administrativa e detecção de reuso.

## Logs e traces

Nenhum código registra senha, token, cookie, código MFA, segredo TOTP ou cabeçalho `Authorization`; o logging HTTP com corpo/cabeçalhos não está ativado e o EF Core não usa `EnableSensitiveDataLogging`. O teste `Logs_traces_and_audit_never_contain_credentials_tokens_or_codes` liga logs em `Trace` (inclusive EF Core e ASP.NET Core), escuta todas as `ActivitySource` e percorre login, refresh, MFA (setup, confirmação, recuperação), troca e recuperação de senha, verificando que nenhum desses valores aparece em logs, spans, eventos ou auditoria. As exceções em serviços de fundo registram só o tipo.
