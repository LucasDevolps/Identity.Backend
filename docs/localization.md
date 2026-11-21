# Idiomas (pt-BR e en)

Todos os textos da aplicação ficam em arquivos `.resx`, um par por projeto (`Resources/*Messages.resx` para `pt-BR`, que é a cultura neutra, e `Resources/*Messages.en.resx`). As classes de acesso são geradas pelo MSBuild (`Directory.Build.targets`). O teste `ResourceParityTests` exige as mesmas chaves e os mesmos marcadores (`{0}`, `{Policy}`) nas duas culturas.

## Requisições HTTP

| Regra | Comportamento |
| --- | --- |
| Culturas suportadas | `pt-BR` e `en`. |
| Cultura padrão | `Localization__DefaultCulture` (padrão `pt-BR`). Usada quando a requisição não envia `Accept-Language`. |
| Seleção | Só pelo cabeçalho `Accept-Language`, respeitando os pesos `q`. Culturas específicas caem para a cultura pai suportada (`en-US`, `en-GB` → `en`). |
| Idioma não suportado | `fr-FR`, `es` etc. recebem a cultura padrão. |
| Resposta | `Content-Language` informa a cultura usada. |
| CORS | `Accept-Language` está entre os cabeçalhos permitidos. |

O que muda com o idioma: `title` dos ProblemDetails (inclusive 400/401/403/404/405/415/500 gerados pelo framework), `fieldErrors[].message`, mensagens de sucesso (por exemplo o `message` do `202` de `password/forgot`) e o conteúdo dos e-mails.

O que **não** muda: status HTTP, `code`, a lista `errors`, `fieldErrors[].field` e `fieldErrors[].code`, valores de `status` (`authenticated`, `mfa_required`, `mfa_enrollment_required`), rotas, nomes de campos JSON e chaves de configuração. Trate erros sempre pelo `code`.

```http
POST /api/auth/password/forgot
Accept-Language: en

{"email":""}
```

```json
{"title":"The request is not valid.","status":400,"code":"invalid_request","errors":["email"],
 "fieldErrors":[{"field":"email","code":"required","message":"The 'email' field is required."}]}
```

Sem `Accept-Language`, a mesma requisição responde com `code` e `fieldErrors[].code` idênticos e textos em português.

## E-mails

O e-mail é enfileirado com a cultura da requisição que o originou (`EmailRequest.Culture`) e renderizado no processamento em segundo plano com essa cultura, assunto e corpo. Exemplos: `forgot` com `Accept-Language: en` envia `…: password reset`; sem cabeçalho, `…: redefinição de senha`. A criação de usuário por um administrador usa o idioma da requisição do administrador.

O primeiro administrador, criado pela CLI, recebe o e-mail na cultura padrão do operador ou na informada em `bootstrap-admin --culture en`.

## CLI e logs

- A saída da CLI (`migrate`, `bootstrap-admin`, `healthcheck`) usa `Localization__DefaultCulture`.
- Os logs usam a mesma cultura de operador. Os campos estruturados (`Policy`, `Reason`, `EventType`, `Outcome`, `ExceptionType` …) têm o mesmo nome nos dois idiomas, então consultas e alertas devem usar os campos, não o texto.
- A validação de configuração na inicialização também é localizada e cita só a chave de configuração com problema.
