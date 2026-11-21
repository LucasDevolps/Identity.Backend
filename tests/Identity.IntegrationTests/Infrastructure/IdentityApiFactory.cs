using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using Identity.Application.Abstractions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Time.Testing;

namespace Identity.IntegrationTests.Infrastructure;

public sealed class IdentityApiFactory : WebApplicationFactory<Program>
{
    public const string Issuer = "https://identity.test";
    public const string Audience = "https://api.test";
    public const string AllowedOrigin = "https://app.test";
    public const string ServiceClientId = "orders-api";
    public const string ServiceClientSecret = "orders-api-test-secret";
    public const string DefaultRemoteIp = "192.0.2.10";
    public const string RemoteIpHeader = "X-Test-Remote-IP";

    public static readonly string SigningKeyPem = CreateSigningKey();

    public IdentityApiFactory(string connectionString, string? redisConnection = null)
    {
        ConnectionString = connectionString;
        Settings = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["ConnectionStrings:Identity"] = connectionString,
            ["ConnectionStrings:Redis"] = redisConnection ?? string.Empty,
            ["Deployment:Id"] = "test",
            ["Jwt:Issuer"] = Issuer,
            ["Jwt:Audiences:0"] = Audience,
            ["Jwt:SigningKey:KeyId"] = "test-key-1",
            ["Jwt:SigningKey:PrivateKeyPem"] = SigningKeyPem,
            ["PasswordHashing:Iterations"] = "100000",
            ["PasswordReset:ResetLinkTemplate"] = "https://app.test/reset-password#token={token}",
            ["PasswordReset:ActivationLinkTemplate"] = "https://app.test/activate#token={token}",
            ["Smtp:Host"] = "smtp.test",
            ["Smtp:From"] = "no-reply@identity.test",
            ["Cors:AllowedOrigins:0"] = AllowedOrigin,
            ["ServiceClients:Clients:0:Id"] = ServiceClientId,
            ["ServiceClients:Clients:0:SecretSha256"] = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(ServiceClientSecret))),
            ["InternalEndpoints:RequiredHost"] = string.Empty,
            ["ReverseProxy:KnownProxies:0"] = "10.0.0.1",
            ["Logging:LogLevel:Default"] = "Information",
            ["Logging:LogLevel:Microsoft.EntityFrameworkCore"] = "Warning",
        };
        foreach (var policy in new[] { "login", "mfa", "refresh", "password-forgot", "password-reset", "password-change" })
        {
            Settings[$"RateLimiting:Policies:{policy}:PermitLimit"] = "100000";
            Settings[$"RateLimiting:Policies:{policy}:WindowSeconds"] = "60";
        }
    }

    public string ConnectionString { get; }

    public Dictionary<string, string?> Settings { get; }

    public FakeTimeProvider Clock { get; } = new(DateTimeOffset.UtcNow);

    public TestEmailSender Emails { get; } = new();

    public LogCapture Logs { get; } = new();

    public IdentityApiFactory With(string key, string? value)
    {
        Settings[key] = value;
        return this;
    }

    public IdentityApiFactory Start()
    {
        _ = Server;
        return this;
    }

    public HttpClient CreateHttpsClient() => CreateClient(new WebApplicationFactoryClientOptions
    {
        BaseAddress = new Uri("https://localhost"),
        HandleCookies = false,
        AllowAutoRedirect = false,
    });

    public AuthClient CreateAuthClient() => new(CreateHttpsClient());

    public TestUserBuilder User() => new(this);

    public async Task<T> WithScopeAsync<T>(Func<IServiceProvider, Task<T>> action)
    {
        using var scope = Services.CreateScope();
        return await action(scope.ServiceProvider);
    }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Testing");
        builder.ConfigureAppConfiguration((_, configuration) => configuration.AddInMemoryCollection(Settings));
        builder.ConfigureLogging(logging =>
        {
            logging.ClearProviders();
            logging.AddProvider(Logs);
        });
        builder.ConfigureTestServices(services =>
        {
            services.AddSingleton<TimeProvider>(Clock);
            services.AddSingleton<IEmailSender>(Emails);
            services.AddSingleton<Microsoft.AspNetCore.Hosting.IStartupFilter>(new RemoteIpStartupFilter());
        });
    }

    private static string CreateSigningKey()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return key.ExportPkcs8PrivateKeyPem();
    }

    private sealed class RemoteIpStartupFilter : Microsoft.AspNetCore.Hosting.IStartupFilter
    {
        public Action<Microsoft.AspNetCore.Builder.IApplicationBuilder> Configure(Action<Microsoft.AspNetCore.Builder.IApplicationBuilder> next) => app =>
        {
            app.Use((Microsoft.AspNetCore.Http.HttpContext context, Microsoft.AspNetCore.Http.RequestDelegate nextMiddleware) =>
            {
                var header = context.Request.Headers[RemoteIpHeader].ToString();
                context.Connection.RemoteIpAddress = IPAddress.Parse(string.IsNullOrEmpty(header) ? DefaultRemoteIp : header);
                return nextMiddleware(context);
            });
            next(app);
        };
    }
}

public sealed class TestEmailSender : IEmailSender
{
    private readonly ConcurrentQueue<EmailMessage> _messages = new();

    public IReadOnlyList<EmailMessage> Messages => _messages.ToList();

    public Task SendAsync(EmailMessage message, CancellationToken cancellationToken)
    {
        _messages.Enqueue(message);
        return Task.CompletedTask;
    }

    public async Task<EmailMessage> WaitForAsync(string to, string subjectFragment, int skip = 0)
    {
        for (var attempt = 0; attempt < 100; attempt++)
        {
            var match = _messages.Where(m => m.To == to && m.Subject.Contains(subjectFragment, StringComparison.Ordinal)).Skip(skip).FirstOrDefault();
            if (match is not null)
            {
                return match;
            }

            await Task.Delay(50);
        }

        throw new TimeoutException($"No e-mail '{subjectFragment}' was delivered.");
    }

    public static string TokenFrom(EmailMessage message)
    {
        var marker = message.TextBody.IndexOf("#token=", StringComparison.Ordinal);
        var start = marker + "#token=".Length;
        var end = message.TextBody.IndexOf('\n', start);
        return Uri.UnescapeDataString(message.TextBody[start..(end < 0 ? message.TextBody.Length : end)].Trim());
    }
}

public sealed class LogCapture : ILoggerProvider
{
    private readonly ConcurrentQueue<string> _entries = new();

    public IReadOnlyList<string> Entries => _entries.ToList();

    public ILogger CreateLogger(string categoryName) => new CapturingLogger(categoryName, _entries);

    public void Dispose()
    {
    }

    private sealed class CapturingLogger(string category, ConcurrentQueue<string> entries) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull
        {
            entries.Enqueue($"{category} scope {state}");
            return null;
        }

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            var builder = new StringBuilder().Append(category).Append(' ').Append(logLevel).Append(' ').Append(formatter(state, exception));
            if (state is IEnumerable<KeyValuePair<string, object?>> values)
            {
                foreach (var (key, value) in values)
                {
                    builder.Append(" | ").Append(key).Append('=').Append(value);
                }
            }

            if (exception is not null)
            {
                builder.Append(" | exception=").Append(exception);
            }

            entries.Enqueue(builder.ToString());
        }
    }
}
