using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Logging;
using VulnShop.Features.Products;

namespace VulnShop.Tests;

public class VulnShopFactory : WebApplicationFactory<Program>
{
    private readonly string _dbPath = Path.Combine(Path.GetTempPath(), $"vulnshop-{Guid.NewGuid():N}.db");

    /// <summary>Records every URL the vulnerable endpoint fetches, instead of touching the network.</summary>
    public RecordingHandler NaiveOutbound { get; } = new();

    /// <summary>The ASP.NET Core environment the app runs in. Chapter 3 tests override it with "Production".</summary>
    protected virtual string EnvironmentName => "Development";

    /// <summary>Extra configuration values, applied on top of appsettings.</summary>
    protected virtual IReadOnlyDictionary<string, string> Settings => new Dictionary<string, string>();

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment(EnvironmentName);
        builder.UseSetting("ConnectionStrings:VulnShop", $"Data Source={_dbPath}");
        // Chapter 8 limits logins per client address; every test client shares one address, so the default is generous.
        builder.UseSetting("RateLimits:Login:PermitLimit", "1000");
        foreach (var (key, value) in Settings) builder.UseSetting(key, value);
        // Chapter 10: keep every log record in memory, after redaction, so tests can read what a log sink would see.
        builder.ConfigureLogging(logging => logging.AddFakeLogging());
        builder.ConfigureTestServices(services =>
            services.AddHttpClient(ImageImportEndpoints.NaiveClient)
                .ConfigurePrimaryHttpMessageHandler(() => NaiveOutbound));
    }

    /// <summary>Every log record the app wrote, as a log sink receives it (after redaction).</summary>
    public FakeLogCollector Logs => Services.GetFakeLogCollector();

    public async Task<HttpClient> ClientFor(string userName)
    {
        var client = CreateClient();
        var response = await client.PostAsJsonAsync("/auth/token", new { userName, password = $"{userName}-password" });
        response.EnsureSuccessStatusCode();
        var json = await response.Content.ReadFromJsonAsync<JsonElement>();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", json.GetProperty("access_token").GetString());
        return client;
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        File.Delete(_dbPath);
    }
}

public sealed class RecordingHandler : HttpMessageHandler
{
    public List<Uri> Requests { get; } = [];

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        Requests.Add(request.RequestUri!);
        return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("{\"AccessKeyId\":\"ASIA-FAKE\",\"SecretAccessKey\":\"fake-secret\"}"),
        });
    }
}
