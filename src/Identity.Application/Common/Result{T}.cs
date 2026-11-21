namespace Identity.Application.Common;

public sealed class Result<T> : Result
{
    internal Result(T? value, string? error, IReadOnlyList<string>? details)
        : base(error, details) => Value = value;

    public T? Value { get; }
}
