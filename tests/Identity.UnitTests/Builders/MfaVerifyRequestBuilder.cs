using Identity.Api.Http;

namespace Identity.UnitTests.Builders;

public sealed class MfaVerifyRequestBuilder
{
    private string? _mfaToken = new('t', 43);
    private string? _code = "123456";
    private string? _recoveryCode;

    public MfaVerifyRequestBuilder WithMfaToken(string? token)
    {
        _mfaToken = token;
        return this;
    }

    public MfaVerifyRequestBuilder WithCode(string? code)
    {
        _code = code;
        return this;
    }

    public MfaVerifyRequestBuilder WithRecoveryCode(string? recoveryCode)
    {
        _recoveryCode = recoveryCode;
        return this;
    }

    public MfaVerifyRequest Build() => new(_mfaToken, _code, _recoveryCode);
}
