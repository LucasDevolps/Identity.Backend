# Cloudflare Turnstile no login

O Turnstile adiciona um desafio ao formulário de login. A tela gera um token e o envia com a solicitação de login. A API valida o token com o Siteverify antes de conferir as credenciais, após aplicar o rate limit. Esta documentação prepara a configuração. A integração depende das alterações na API e nas telas consumidoras.

## Configuração para homologação e produção

1. No painel da Cloudflare, abra **Turnstile** e crie um widget para o ambiente.
2. Cadastre o hostname da página que renderiza o formulário de login. Se a tela estiver em `app.cliente.example` e a API em `auth.cliente.example`, cadastre `app.cliente.example`.
3. Disponibilize a **sitekey** na configuração pública da tela de login.
4. Guarde a **secret key** no gerenciador de segredos do ambiente da API. Evite valores reais no Git, no frontend e nos logs.
5. Permita que a API acesse `https://challenges.cloudflare.com/turnstile/v0/siteverify` por HTTPS. Se o frontend aplicar CSP, configure as permissões do widget conforme a documentação da Cloudflare.
6. Use widgets separados por ambiente. Valide em homologação o hostname e a ação `login` devolvidos pelo Siteverify antes de ativar a exigência do token para clientes reais.

O Turnstile pode ser usado com o HTTPS já existente. Para publicação da API por túnel, consulte [Cloudflare Tunnel](cloudflare.md).

## Teste local

Use as [chaves oficiais de teste](https://developers.cloudflare.com/turnstile/troubleshooting/testing/) no frontend e na API. Elas permitem exercitar o fluxo em localhost, incluindo sucesso, rejeição e a resposta de token expirado ou duplicado.

O Siteverify retorna `example.com` como hostname em caso de sucesso com a chave de teste e omite `action`. Cubra a conferência desses campos em testes de integração com respostas controladas e valide os valores reais em homologação. Restrinja o uso de chaves de teste ao ambiente local ou de testes.

## Referências

- [Primeiros passos com Turnstile](https://developers.cloudflare.com/turnstile/get-started/)
- [Validação no servidor](https://developers.cloudflare.com/turnstile/get-started/server-side-validation/)
- [Política de segurança de conteúdo](https://developers.cloudflare.com/turnstile/reference/content-security-policy/)
