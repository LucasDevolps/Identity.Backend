# Integração de uma nova API

O exemplo completo está em [`samples/Identity.Sample.ConsumerApi`](../samples/Identity.Sample.ConsumerApi) e é testado em `ConsumerApiTests` (token válido, audience errada, issuer errado, chave não publicada, token expirado, sessão revogada e serviço de identidade fora do ar).

## 1. Validar o JWT localmente

Cada requisição é validada na própria API, sem consultar o SQL Server central. As chaves públicas vêm de `/.well-known/jwks.json`, descobertas por `/.well-known/identity-configuration` (documento com `issuer` e `jwks_uri`; não é um provedor OIDC).

```csharp
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer(options =>
{
    options.MetadataAddress = "https://auth.cliente.example/.well-known/identity-configuration";
    options.MapInboundClaims = false;
    options.RefreshOnIssuerKeyNotFound = true;
    options.AutomaticRefreshInterval = TimeSpan.FromMinutes(10);
    options.TokenValidationParameters = new TokenValidationParameters
    {
        ValidIssuer = "https://auth.cliente.example",
        ValidAudience = "https://api.cliente.example",
        ValidAlgorithms = [SecurityAlgorithms.EcdsaSha256, SecurityAlgorithms.RsaSha256],
        ValidTypes = ["at+jwt"],
        NameClaimType = "sub",
        RoleClaimType = "role",
        ClockSkew = TimeSpan.FromSeconds(30),
    };
});
```

- Use `sub` (GUID estável) como chave dos vínculos do seu sistema (empresa, unidade, perfil de negócio). O token não traz e-mail nem nome; consulte `GET /api/auth/me` com o próprio token quando precisar.
- `RequireHttpsMetadata` deve ficar `true`. O Compose local usa `false` só porque o consumidor fala com o serviço pela rede interna do Docker.
- A audience da nova API precisa estar em `Jwt__Audiences` do serviço de identidade daquele cliente.

> **Limite da validação local:** um token já emitido continua aceito até expirar (10 min por padrão), mesmo depois de logout, troca de senha ou desativação da conta. Para operações que exigem confirmação imediata, use o passo 2.

## 2. Confirmar a sessão em operações sensíveis

1. Gere um segredo aleatório para a nova API e registre no serviço de identidade apenas o hash:

   ```bash
   secret="$(openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | head -c 40)"
   printf '%s' "$secret" | sha256sum   # vai em ServiceClients__Clients__N__SecretSha256
   ```

   `ServiceClients__Clients__N__Id=minha-api` e `ServiceClients__Clients__N__SecretSha256=<hash>`. O segredo em claro fica só no cofre da nova API.

2. Na operação sensível, envie o access token recebido para a porta interna (8081), autenticando com Basic:

   ```http
   POST http://identity-api:8081/internal/sessions/validate
   Authorization: Basic base64(minha-api:<segredo>)
   Content-Type: application/json

   {"accessToken":"<jwt do usuário>"}
   ```

   Resposta `200 {"active":true,"sub":"…","sid":"…","exp":"…"}` ou `200 {"active":false}`. Credencial de serviço inválida: `401`.

3. Trate `active=false` como `401`. Se o serviço de identidade não responder, **falhe fechado** (`503`), como faz `RequireActiveSessionFilter` no exemplo.

A rota `/internal` só responde no host `*:8081` (`InternalEndpoints__RequiredHost`), que não deve passar pelo proxy público.

## 3. Checklist

- [ ] audience da API adicionada a `Jwt__Audiences` do cliente;
- [ ] `ValidIssuer`, `ValidAudience`, `ValidAlgorithms` e `ValidTypes` explícitos;
- [ ] JWKS por HTTPS com atualização automática (rotação de chaves sem deploy do consumidor);
- [ ] cliente de serviço registrado (hash) apenas se houver operação sensível;
- [ ] autorização de negócio decidida pela própria API a partir do `sub`.
