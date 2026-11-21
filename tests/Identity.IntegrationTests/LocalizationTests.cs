using System.Net;
using System.Text.Json;
using Identity.IntegrationTests.Infrastructure;

namespace Identity.IntegrationTests;

public sealed class LocalizationTests(SqlServerFixture sql)
{
    private const string PortugueseInvalidRequest = "A requisição não é válida.";
    private const string EnglishInvalidRequest = "The request is not valid.";

    [Fact]
    public async Task Same_validation_error_keeps_the_code_and_changes_the_messages_with_accept_language()
    {
        var factory = await sql.SharedFactoryAsync("l10n");
        var portuguese = factory.CreateAuthClient();
        portuguese.AcceptLanguage = "pt-BR";
        var english = factory.CreateAuthClient();
        english.AcceptLanguage = "en";

        var inPortuguese = await portuguese.PostJsonAsync("/api/auth/password/forgot", new { email = (string?)null });
        var inEnglish = await english.PostJsonAsync("/api/auth/password/forgot", new { email = (string?)null });

        var pt = await AuthClient.JsonAsync(inPortuguese);
        var en = await AuthClient.JsonAsync(inEnglish);
        Assert.Equal(HttpStatusCode.BadRequest, inPortuguese.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, inEnglish.StatusCode);
        Assert.Equal("invalid_request", pt.GetProperty("code").GetString());
        Assert.Equal("invalid_request", en.GetProperty("code").GetString());
        Assert.Equal(["email"], pt.GetProperty("errors").EnumerateArray().Select(e => e.GetString()));
        Assert.Equal(["email"], en.GetProperty("errors").EnumerateArray().Select(e => e.GetString()));
        Assert.Equal(PortugueseInvalidRequest, pt.GetProperty("title").GetString());
        Assert.Equal(EnglishInvalidRequest, en.GetProperty("title").GetString());
        Assert.Equal("O campo 'email' é obrigatório.", FieldError(pt, "email").GetProperty("message").GetString());
        Assert.Equal("The 'email' field is required.", FieldError(en, "email").GetProperty("message").GetString());
        Assert.Equal("required", FieldError(pt, "email").GetProperty("code").GetString());
        Assert.Equal("required", FieldError(en, "email").GetProperty("code").GetString());
        Assert.Equal("pt-BR", inPortuguese.Content.Headers.ContentLanguage.Single());
        Assert.Equal("en", inEnglish.Content.Headers.ContentLanguage.Single());
    }

    [Fact]
    public async Task Requests_without_accept_language_use_brazilian_portuguese()
    {
        var factory = await sql.SharedFactoryAsync("l10n");

        var response = await factory.CreateAuthClient().PostJsonAsync("/api/auth/password/forgot", new { email = (string?)null });

        Assert.Equal(PortugueseInvalidRequest, (await AuthClient.JsonAsync(response)).GetProperty("title").GetString());
        Assert.Equal("pt-BR", response.Content.Headers.ContentLanguage.Single());
    }

    [Fact]
    public async Task Unsupported_languages_fall_back_to_brazilian_portuguese()
    {
        var factory = await sql.SharedFactoryAsync("l10n");
        var spanish = factory.CreateAuthClient();
        spanish.AcceptLanguage = "es-ES, de;q=0.8";
        var portugal = factory.CreateAuthClient();
        portugal.AcceptLanguage = "pt-PT";

        var fromSpanish = await AuthClient.JsonAsync(await spanish.PostJsonAsync("/api/auth/password/forgot", new { email = (string?)null }));
        var fromPortugal = await AuthClient.JsonAsync(await portugal.PostJsonAsync("/api/auth/password/forgot", new { email = (string?)null }));

        Assert.Equal(PortugueseInvalidRequest, fromSpanish.GetProperty("title").GetString());
        Assert.Equal(PortugueseInvalidRequest, fromPortugal.GetProperty("title").GetString());
    }

    [Fact]
    public async Task Regional_and_weighted_english_resolve_to_english()
    {
        var factory = await sql.SharedFactoryAsync("l10n");
        var regional = factory.CreateAuthClient();
        regional.AcceptLanguage = "en-GB";
        var weighted = factory.CreateAuthClient();
        weighted.AcceptLanguage = "fr-FR, en;q=0.7, pt-BR;q=0.5";

        var fromRegional = await AuthClient.JsonAsync(await regional.PostJsonAsync("/api/auth/password/forgot", new { email = (string?)null }));
        var fromWeighted = await AuthClient.JsonAsync(await weighted.PostJsonAsync("/api/auth/password/forgot", new { email = (string?)null }));

        Assert.Equal(EnglishInvalidRequest, fromRegional.GetProperty("title").GetString());
        Assert.Equal(EnglishInvalidRequest, fromWeighted.GetProperty("title").GetString());
    }

    [Fact]
    public async Task Authentication_errors_and_success_messages_are_localized()
    {
        var factory = await sql.SharedFactoryAsync("l10n");
        var english = factory.CreateAuthClient();
        english.AcceptLanguage = "en";
        var portuguese = factory.CreateAuthClient();

        var rejected = await AuthClient.JsonAsync(await english.LoginAsync("nobody@example.com", "wrong password value"));
        var rejectedPt = await AuthClient.JsonAsync(await portuguese.LoginAsync("nobody@example.com", "wrong password value"));
        var accepted = await AuthClient.JsonAsync(await english.PostJsonAsync("/api/auth/password/forgot", new { email = "nobody@example.com" }));
        var acceptedPt = await AuthClient.JsonAsync(await portuguese.PostJsonAsync("/api/auth/password/forgot", new { email = "nobody@example.com" }));

        Assert.Equal("Invalid credentials.", rejected.GetProperty("title").GetString());
        Assert.Equal("Credenciais inválidas.", rejectedPt.GetProperty("title").GetString());
        Assert.Equal(rejected.GetProperty("code").GetString(), rejectedPt.GetProperty("code").GetString());
        Assert.Equal("If the account can receive e-mail, instructions to reset the password will be sent.", accepted.GetProperty("message").GetString());
        Assert.StartsWith("Se a conta puder receber e-mails", acceptedPt.GetProperty("message").GetString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Framework_generated_bad_request_is_localized_and_carries_a_code()
    {
        var factory = await sql.SharedFactoryAsync("l10n");
        var english = factory.CreateAuthClient();
        english.AcceptLanguage = "en";

        var malformed = await english.PostRawJsonAsync("/api/auth/password/forgot", "{ not json");
        var unknownField = await factory.CreateAuthClient().PostRawJsonAsync("/api/auth/password/forgot", "{\"email\":\"a@example.com\",\"extra\":1}");

        Assert.Equal(HttpStatusCode.BadRequest, malformed.StatusCode);
        var english400 = await AuthClient.JsonAsync(malformed);
        Assert.Equal("invalid_request", english400.GetProperty("code").GetString());
        Assert.Equal(EnglishInvalidRequest, english400.GetProperty("title").GetString());
        Assert.Equal(HttpStatusCode.BadRequest, unknownField.StatusCode);
        Assert.Equal(PortugueseInvalidRequest, (await AuthClient.JsonAsync(unknownField)).GetProperty("title").GetString());
    }

    [Fact]
    public async Task Emails_use_the_language_of_the_request_that_triggered_them()
    {
        await using var factory = new IdentityApiFactory(await sql.CreateDatabaseAsync("l10nmail"));
        var englishUser = await factory.User().CreateAsync();
        var portugueseUser = await factory.User().CreateAsync();
        var english = factory.CreateAuthClient();
        english.AcceptLanguage = "en-US";

        await english.PostJsonAsync("/api/auth/password/forgot", new { email = englishUser.Email });
        await factory.CreateAuthClient().PostJsonAsync("/api/auth/password/forgot", new { email = portugueseUser.Email });

        var inEnglish = await factory.Emails.WaitForAsync(englishUser.Email, "password reset");
        var inPortuguese = await factory.Emails.WaitForAsync(portugueseUser.Email, "redefinição de senha");
        Assert.Equal("en", inEnglish.Culture);
        Assert.StartsWith("We received a request to reset your password.", inEnglish.TextBody, StringComparison.Ordinal);
        Assert.Equal("pt-BR", inPortuguese.Culture);
        Assert.StartsWith("Recebemos um pedido para redefinir a sua senha.", inPortuguese.TextBody, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Activation_email_sent_by_an_administrator_follows_the_administrator_request_language()
    {
        await using var factory = new IdentityApiFactory(await sql.CreateDatabaseAsync("l10nadmin"));
        var admin = await Sessions.AdministratorAsync(factory);
        admin.AcceptLanguage = "en";
        var email = $"new-{Guid.NewGuid():N}@example.com";

        var created = await admin.PostJsonAsync("/api/admin/users", new { email, displayName = "New User", isAdministrator = false });

        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        var message = await factory.Emails.WaitForAsync(email, "activate your account");
        Assert.Equal("en", message.Culture);
    }

    private static JsonElement FieldError(JsonElement problem, string field) =>
        problem.GetProperty("fieldErrors").EnumerateArray().Single(e => e.GetProperty("field").GetString() == field);
}
