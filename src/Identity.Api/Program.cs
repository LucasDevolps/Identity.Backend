using Identity.Api.Cli;
using Identity.Api.Hosting;

if (args.Length > 0 && CommandLine.IsCommand(args[0]))
{
    return await CommandLine.RunAsync(args, Console.Out, CancellationToken.None);
}

var builder = WebApplication.CreateBuilder(args);
builder.AddIdentityApi();
var app = builder.Build();
app.UseIdentityApi();
await app.RunAsync();
return 0;

public partial class Program;
