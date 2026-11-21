# Cloudflare (opcional, somente com custo zero)

O serviço roda completo sem Cloudflare (Caddy local com HTTPS, ou o proxy/balanceador do ambiente do cliente). O overlay [`compose.cloudflare.yaml`](../compose.cloudflare.yaml) adiciona um conector `cloudflared` para expor a API por um **Cloudflare Tunnel**, sem abrir portas de entrada no servidor. Nada disso foi ativado nesta entrega: nenhum túnel foi criado, nenhum DNS foi alterado e a API não foi exposta.

## O que a documentação oficial diz (consultada em 20/11/2026)

| Pergunta | Resposta | Fonte |
| --- | --- | --- |
| O Tunnel é gratuito? | Sim: "Available on all plans". O plano Zero Trust Free custa US$ 0 para até 50 usuários. | developers.cloudflare.com/tunnel/ e cloudflare.com/plans/sase-zero-trust.md |
| Precisa de domínio? | **Sim** para publicar a aplicação num hostname: "A domain on Cloudflare (required to publish applications)". Nos planos Free e Pro o domínio precisa usar a configuração completa (nameservers da Cloudflare). | developers.cloudflare.com/tunnel/get-started/ e developers.cloudflare.com/dns/zone-setups/full-setup/ |
| A Cloudflare dá um domínio grátis? | Não encontrado. O Registrar vende a preço de custo, "Starting at $7.85" por ano. Um domínio que o cliente já tenha pode ser usado sem custo adicional. | cloudflare.com/plans/network-cdn.md |
| HTTPS na borda | Plano Free inclui "Universal SSL Certificate". | cloudflare.com/plans/network-cdn.md |
| Quick Tunnels (`trycloudflare.com`) | Não exigem conta nem domínio, mas são "for testing and development", sem garantia de disponibilidade, até 200 requisições simultâneas, sem SSE e com hostname aleatório a cada execução. **Não servem para produção** e o hostname variável quebra `Jwt__Issuer`, CORS e links de recuperação. | developers.cloudflare.com/tunnel/get-started/quick-tunnels/ |
| Cabeçalhos para a origem | `CF-Connecting-IP`, `X-Forwarded-For` (igual ao IP do visitante quando ele não enviou um; senão a Cloudflare acrescenta) e `X-Forwarded-Proto` (`https` por padrão). | developers.cloudflare.com/fundamentals/reference/http-headers/ |
| Token do conector | `cloudflared tunnel run --token <TOKEN>` ou a variável `TUNNEL_TOKEN` (túneis gerenciados remotamente). | developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/configure-tunnels/run-parameters/ |

Não foi encontrada na documentação consultada uma exigência de meio de pagamento para o plano Zero Trust Free; confirme no momento do cadastro.

**Conclusão:** existe configuração gratuita compatível (Tunnel no plano Free), desde que o cliente **já tenha um domínio** na Cloudflare. Sem domínio, a única opção gratuita é o Quick Tunnel, adequado apenas a testes. O custo de um domínio novo é o do registro anual.

## Pré-requisitos

1. Conta Cloudflare (plano Free) e o domínio do cliente adicionado em configuração completa (nameservers da Cloudflare).
2. Um túnel gerenciado remotamente criado no painel (Zero Trust → Networks → Tunnels), com o hostname público, por exemplo `auth.cliente.example`, apontando para o serviço `http://identity-api:8080`.
3. O token do túnel guardado fora do Git.

## Ativação

No `.env` do cliente:

```bash
CLOUDFLARE_TUNNEL_TOKEN=<token do painel>
PUBLIC_BASE_URL=https://auth.cliente.example
APP_PUBLIC_URL=https://app.cliente.example
CORS_ALLOWED_ORIGIN=https://app.cliente.example
```

```bash
docker compose -f compose.yaml -f compose.cloudflare.yaml up -d
```

- O `cloudflared` recebe IP fixo (`${EDGE_SUBNET_PREFIX}.11`) na rede `edge`, já listado em `ReverseProxy__KnownProxies`; assim a API usa o IP real do visitante (`X-Forwarded-For`, valor mais à direita) e reconhece HTTPS (`X-Forwarded-Proto`), o que mantém cookies `Secure`, antiforgery, HSTS e rate limiting por IP corretos.
- SQL Server e Redis continuam só na rede interna `backend`; o túnel só alcança a porta 8080 da API. Não publique a porta 8081 (rotas internas) no túnel.
- O conector abre apenas conexões de saída; nenhuma porta de entrada precisa ser aberta no servidor.
- Para remover, `docker compose -f compose.yaml -f compose.cloudflare.yaml rm -sf cloudflared` e apague o túnel e o registro DNS no painel.
