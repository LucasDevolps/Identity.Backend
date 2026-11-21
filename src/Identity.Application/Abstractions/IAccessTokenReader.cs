namespace Identity.Application.Abstractions;

public interface IAccessTokenReader
{
    Task<AccessTokenSubject?> ReadAsync(string token, CancellationToken cancellationToken);
}
