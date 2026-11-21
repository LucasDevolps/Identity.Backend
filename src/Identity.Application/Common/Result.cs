namespace Identity.Application.Common;

public class Result
{
    protected Result(string? error, IReadOnlyList<string>? details)
    {
        Error = error;
        Details = details ?? [];
    }

    public bool Succeeded => Error is null;

    public string? Error { get; }

    public IReadOnlyList<string> Details { get; }

    public static Result Success() => new(null, null);

    public static Result Failure(string error, IReadOnlyList<string>? details = null) => new(error, details);

    public static Result<T> Success<T>(T value) => new(value, null, null);

    public static Result<T> Failure<T>(string error, IReadOnlyList<string>? details = null) => new(default, error, details);
}
