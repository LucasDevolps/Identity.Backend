using System.Collections.Concurrent;
using Identity.Application.Abstractions;

namespace Identity.IntegrationTests.Infrastructure;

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
