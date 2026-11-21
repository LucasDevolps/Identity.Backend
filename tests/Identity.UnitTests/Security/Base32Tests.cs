using System.Text;
using Identity.Application.Security;

namespace Identity.UnitTests.Security;

public sealed class Base32Tests
{
    [Fact]
    public void Encodes_rfc4648_vector() => Assert.Equal("MZXW6YTBOI", Base32.Encode(Encoding.ASCII.GetBytes("foobar")));

    [Fact]
    public void Encodes_partial_block() => Assert.Equal("MY", Base32.Encode(Encoding.ASCII.GetBytes("f")));

    [Fact]
    public void Encodes_empty_input() => Assert.Equal(string.Empty, Base32.Encode([]));
}
