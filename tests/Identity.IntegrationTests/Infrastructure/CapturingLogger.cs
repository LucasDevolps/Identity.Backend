using System.Collections.Concurrent;
using System.Text;
using Microsoft.Extensions.Logging;

namespace Identity.IntegrationTests.Infrastructure;

internal sealed class CapturingLogger(string category, ConcurrentQueue<string> entries) : ILogger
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
