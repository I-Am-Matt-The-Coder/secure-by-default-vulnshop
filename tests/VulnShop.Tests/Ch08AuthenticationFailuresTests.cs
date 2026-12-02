using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace VulnShop.Tests;

/// <summary>Chapter 8 tests lock accounts and count logins, so each test gets a fresh app and database.</summary>
public sealed class AuthenticationFactory(int loginLimit = 1000) : VulnShopFactory
{
    protected override IReadOnlyDictionary<string, string> Settings => new Dictionary<string, string>
    {
        ["RateLimits:Login:PermitLimit"] = loginLimit.ToString(),
        ["RateLimits:Login:WindowSeconds"] = "60",
    };

    /// <summary>Signs a token with the app's own key, to test what the validation accepts and refuses.</summary>
    public string Mint(string role = "Customer", string? audience = null, DateTime? expires = null,
        string algorithm = SecurityAlgorithms.HmacSha256)
    {
        var config = Services.GetRequiredService<IConfiguration>();
        var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(config["Jwt:SigningKey"]!));
        var notBefore = (expires ?? DateTime.UtcNow.AddMinutes(30)).AddMinutes(-30);
        return new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = config["Jwt:Issuer"],
            Audience = audience ?? config["Jwt:Audience"],
            IssuedAt = notBefore,
            NotBefore = notBefore,
            Expires = expires ?? DateTime.UtcNow.AddMinutes(30),
            Subject = new ClaimsIdentity([new Claim("sub", "1"), new Claim("name", "alice"), new Claim("role", role)]),
            SigningCredentials = new SigningCredentials(key, algorithm),
        });
    }

    /// <summary>An unsigned token: header {"alg":"none"}, any claims, empty signature.</summary>
    public static string Unsigned(string role) =>
        $"{Base64Url("{\"alg\":\"none\",\"typ\":\"JWT\"}")}." +
        $"{Base64Url($"{{\"sub\":\"1\",\"name\":\"alice\",\"role\":\"{role}\",\"exp\":4102444800}}")}.";

    private static string Base64Url(string json) => Base64UrlEncoder.Encode(json);

    public HttpClient WithToken(string token)
    {
        var client = CreateClient();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return client;
    }
}

// Seed users: alice / alice-password, bob / bob-password, admin / admin-password.
public sealed class Ch08AuthenticationFailuresTests
{
    private static Task<HttpResponseMessage> Login(HttpClient client, string url, string userName, string password) =>
        client.PostAsJsonAsync(url, new { userName, password });

    // ---------- T9: user enumeration ----------

    [Fact]
    public async Task Vulnerable_login_tells_unknown_users_from_wrong_passwords()
    {
        using var factory = new AuthenticationFactory();
        var client = factory.CreateClient();

        var unknown = await Login(client, "/vulnerable/ch08/auth/token", "mallory", "whatever");
        var wrong = await Login(client, "/vulnerable/ch08/auth/token", "alice", "whatever");

        Assert.Equal(HttpStatusCode.NotFound, unknown.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, wrong.StatusCode);
    }

    [Fact]
    public async Task Fixed_login_gives_the_same_answer_for_unknown_users_and_wrong_passwords()
    {
        using var factory = new AuthenticationFactory();
        var client = factory.CreateClient();

        var unknown = await Login(client, "/auth/token", "mallory", "whatever");
        var wrong = await Login(client, "/auth/token", "alice", "whatever");

        Assert.Equal(HttpStatusCode.Unauthorized, unknown.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, wrong.StatusCode);
        Assert.Equal(await unknown.Content.ReadAsStringAsync(), await wrong.Content.ReadAsStringAsync());
    }

    // ---------- T9: password guessing ----------

    [Fact]
    public async Task Vulnerable_login_accepts_the_right_password_after_twenty_wrong_ones()
    {
        using var factory = new AuthenticationFactory();
        var client = factory.CreateClient();

        for (var i = 0; i < 20; i++)
            await Login(client, "/vulnerable/ch08/auth/token", "alice", $"guess-{i}");
        var response = await Login(client, "/vulnerable/ch08/auth/token", "alice", "alice-password");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task Fixed_login_locks_the_account_after_five_failures()
    {
        using var factory = new AuthenticationFactory();
        var client = factory.CreateClient();

        for (var i = 0; i < 5; i++)
            await Login(client, "/auth/token", "alice", $"guess-{i}");
        var alice = await Login(client, "/auth/token", "alice", "alice-password");
        var bob = await Login(client, "/auth/token", "bob", "bob-password");

        Assert.Equal(HttpStatusCode.Unauthorized, alice.StatusCode); // right password, but locked
        Assert.Equal(HttpStatusCode.OK, bob.StatusCode);              // other accounts are not affected
    }

    [Fact]
    public async Task Fixed_login_resets_the_counter_after_a_successful_login()
    {
        using var factory = new AuthenticationFactory();
        var client = factory.CreateClient();

        for (var i = 0; i < 4; i++)
            await Login(client, "/auth/token", "alice", $"typo-{i}");
        Assert.Equal(HttpStatusCode.OK, (await Login(client, "/auth/token", "alice", "alice-password")).StatusCode);
        for (var i = 0; i < 4; i++)
            await Login(client, "/auth/token", "alice", $"typo-again-{i}");

        var response = await Login(client, "/auth/token", "alice", "alice-password");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task Fixed_login_is_rate_limited_per_client_address()
    {
        using var factory = new AuthenticationFactory(loginLimit: 3);
        var client = factory.CreateClient();

        // Three different accounts, one guess each: no lockout can help, the rate limit must.
        foreach (var user in new[] { "alice", "bob", "admin" })
            await Login(client, "/auth/token", user, "Summer2026!");
        var fourth = await Login(client, "/auth/token", "carol", "Summer2026!");

        Assert.Equal(HttpStatusCode.TooManyRequests, fourth.StatusCode);
        Assert.True(fourth.Headers.RetryAfter is not null, "A 429 should tell the client when to retry.");
    }

    // ---------- T20: JWT validation ----------

    [Fact]
    public async Task Vulnerable_scheme_accepts_an_unsigned_admin_token()
    {
        using var factory = new AuthenticationFactory();
        var forged = factory.WithToken(AuthenticationFactory.Unsigned("Admin"));

        var response = await forged.GetAsync("/vulnerable/ch08/admin/users");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task Fixed_scheme_rejects_an_unsigned_admin_token()
    {
        using var factory = new AuthenticationFactory();
        var forged = factory.WithToken(AuthenticationFactory.Unsigned("Admin"));

        var response = await forged.GetAsync("/api/admin/users");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Vulnerable_scheme_accepts_a_token_that_expired_a_year_ago()
    {
        using var factory = new AuthenticationFactory();
        var client = factory.WithToken(factory.Mint(expires: DateTime.UtcNow.AddYears(-1)));

        var response = await client.GetAsync("/vulnerable/ch08/me");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task Fixed_scheme_rejects_a_token_that_expired_two_minutes_ago()
    {
        using var factory = new AuthenticationFactory();
        // With the default 5-minute clock skew this token would still be accepted.
        var client = factory.WithToken(factory.Mint(expires: DateTime.UtcNow.AddMinutes(-2)));

        var response = await client.GetAsync("/api/me");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Fixed_scheme_rejects_a_token_issued_for_another_api()
    {
        using var factory = new AuthenticationFactory();
        var client = factory.WithToken(factory.Mint(audience: "reporting-api"));

        var response = await client.GetAsync("/api/me");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Fixed_scheme_rejects_a_token_signed_with_an_unexpected_algorithm()
    {
        using var factory = new AuthenticationFactory();
        // Same key, valid signature, but HS512: the API only ever issues HS256.
        var client = factory.WithToken(factory.Mint(algorithm: SecurityAlgorithms.HmacSha512));

        var response = await client.GetAsync("/api/me");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Fixed_scheme_accepts_a_valid_token()
    {
        using var factory = new AuthenticationFactory();
        var client = factory.WithToken(factory.Mint());

        var me = await client.GetFromJsonAsync<JsonElement>("/api/me");

        Assert.Equal("alice", me.GetProperty("name").GetString());
    }
}
