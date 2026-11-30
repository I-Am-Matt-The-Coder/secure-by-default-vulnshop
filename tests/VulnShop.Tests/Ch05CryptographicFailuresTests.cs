using System.Buffers.Binary;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using VulnShop.Data;
using VulnShop.Features.Receipts;
using VulnShop.Security;

namespace VulnShop.Tests;

/// <summary>Production with chapter 3 hardening switched off and the development key copied into production config.</summary>
public sealed class PublishedKeyProductionFactory : VulnShopFactory
{
    protected override string EnvironmentName => "Production";
    protected override IReadOnlyDictionary<string, string> Settings => new Dictionary<string, string>
    {
        ["Jwt:SigningKey"] = JwtSigningKeyValidator.PublishedDevelopmentKey,
        ["Hardening:Enabled"] = "false",
    };
}

// ---------------------------------------------------------------- the signing key

public sealed class Ch05SigningKeyTests
{
    /// <summary>What an attacker does with the key from the public repository: sign their own admin token.</summary>
    internal static string ForgeAdminToken(string key) => new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
    {
        Issuer = "https://vulnshop.local",
        Audience = "vulnshop-api",
        Expires = DateTime.UtcNow.AddHours(1),
        Subject = new ClaimsIdentity([new Claim("sub", "999"), new Claim("name", "mallory"), new Claim("role", "Admin")]),
        SigningCredentials = new SigningCredentials(
            new SymmetricSecurityKey(Encoding.UTF8.GetBytes(key)), SecurityAlgorithms.HmacSha256),
    });

    private sealed class ProductionWithKey(string key) : VulnShopFactory
    {
        protected override string EnvironmentName => "Production";
        protected override IReadOnlyDictionary<string, string> Settings => new Dictionary<string, string>
        {
            ["Jwt:SigningKey"] = key,
        };
    }

    [Fact]
    public async Task Vulnerable_token_forged_with_the_published_key_opens_the_admin_api()
    {
        using var factory = new PublishedKeyProductionFactory();
        var client = factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", ForgeAdminToken(JwtSigningKeyValidator.PublishedDevelopmentKey));

        var response = await client.GetAsync("/api/admin/users");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public void Fixed_app_refuses_to_start_with_the_published_development_key()
    {
        using var factory = new ProductionWithKey(JwtSigningKeyValidator.PublishedDevelopmentKey);

        var error = Assert.Throws<OptionsValidationException>(() => factory.CreateClient());

        Assert.Contains("published development key", error.Message);
    }

    [Fact]
    public void Fixed_app_refuses_to_start_with_a_short_signing_key()
    {
        using var factory = new ProductionWithKey("secret");

        var error = Assert.Throws<OptionsValidationException>(() => factory.CreateClient());

        Assert.Contains("at least 32 bytes", error.Message);
    }

    [Fact]
    public async Task Fixed_token_forged_with_the_published_key_is_rejected()
    {
        using var factory = new ProductionWithKey(Convert.ToBase64String(RandomNumberGenerator.GetBytes(48)));
        var client = factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", ForgeAdminToken(JwtSigningKeyValidator.PublishedDevelopmentKey));

        var response = await client.GetAsync("/api/admin/users");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }
}

// ---------------------------------------------------------------- passwords and receipts

public sealed class Ch05CryptographicFailuresTests(VulnShopFactory factory) : IClassFixture<VulnShopFactory>
{
    private async Task<string> Register(string route, string userName, string password)
    {
        var response = await factory.CreateClient().PostAsJsonAsync(route,
            new { userName, email = $"{userName}@vulnshop.test", password });
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        return StoredHash(userName);
    }

    private string StoredHash(string userName)
    {
        using var scope = factory.Services.CreateScope();
        return scope.ServiceProvider.GetRequiredService<AppDbContext>().Users.Single(u => u.UserName == userName).PasswordHash;
    }

    private static string Sha256Hex(string text) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)));

    [Fact]
    public async Task Vulnerable_registration_stores_an_unsalted_sha256()
    {
        var first = await Register("/vulnerable/ch05/register", "dave", "Summer2026!");
        var second = await Register("/vulnerable/ch05/register", "erin", "Summer2026!");

        Assert.Equal(Sha256Hex("Summer2026!"), first); // a lookup table cracks it instantly
        Assert.Equal(first, second);                    // same password, same hash: crack one, crack both
    }

    [Fact]
    public async Task Fixed_registration_stores_salted_pbkdf2_hashes()
    {
        var first = await Register("/api/register", "frank", "Summer2026!");
        var second = await Register("/api/register", "grace", "Summer2026!");

        Assert.NotEqual(first, second); // a random salt per password
        Assert.False(LegacyAwarePasswordHasher.IsLegacySha256(first));

        // Identity's V3 format: 0x01, PRF, iteration count, salt length, salt, subkey (all big-endian).
        var bytes = Convert.FromBase64String(first);
        Assert.Equal(0x01, bytes[0]);
        Assert.Equal(2u /* HMAC-SHA512 */, BinaryPrimitives.ReadUInt32BigEndian(bytes.AsSpan(1)));
        Assert.Equal(100_000u, BinaryPrimitives.ReadUInt32BigEndian(bytes.AsSpan(5)));
        Assert.Equal(16u, BinaryPrimitives.ReadUInt32BigEndian(bytes.AsSpan(9)));
    }

    [Fact]
    public async Task Fixed_login_upgrades_a_legacy_hash()
    {
        await Register("/vulnerable/ch05/register", "heidi", "heidi-password");

        var response = await factory.CreateClient().PostAsJsonAsync("/auth/token",
            new { userName = "heidi", password = "heidi-password" });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.False(LegacyAwarePasswordHasher.IsLegacySha256(StoredHash("heidi")));
    }

    [Fact]
    public async Task Fixed_login_rejects_a_wrong_password_for_a_legacy_hash()
    {
        await Register("/vulnerable/ch05/register", "ivan", "ivan-password");

        var response = await factory.CreateClient().PostAsJsonAsync("/auth/token",
            new { userName = "ivan", password = "not-ivan-password" });

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.True(LegacyAwarePasswordHasher.IsLegacySha256(StoredHash("ivan")));
    }

    // Order ids from the seed: 1 and 2 belong to alice, 3 belongs to bob.

    [Fact]
    public async Task Vulnerable_receipt_token_can_be_forged_to_read_another_customers_address()
    {
        var token = Convert.ToBase64String(Encoding.UTF8.GetBytes("order:3")).TrimEnd('=');

        var response = await factory.CreateClient().GetAsync($"/vulnerable/ch05/receipts/{token}");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var receipt = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("Corso Italia 9, Torino", receipt.GetProperty("shippingAddress").GetString());
    }

    [Fact]
    public async Task Fixed_forged_receipt_token_returns_404()
    {
        var token = Convert.ToBase64String(Encoding.UTF8.GetBytes("order:3")).TrimEnd('=');

        var response = await factory.CreateClient().GetAsync($"/api/receipts/{token}");

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task Fixed_shared_receipt_opens_without_logging_in()
    {
        var alice = await factory.ClientFor("alice");
        var share = await (await alice.PostAsync("/api/orders/1/share", null)).Content.ReadFromJsonAsync<JsonElement>();

        var response = await factory.CreateClient().GetAsync(share.GetProperty("url").GetString());

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task Fixed_edited_receipt_token_returns_404()
    {
        var alice = await factory.ClientFor("alice");
        var share = await (await alice.PostAsync("/api/orders/1/share", null)).Content.ReadFromJsonAsync<JsonElement>();
        var token = share.GetProperty("token").GetString()!;
        var edited = token[..^2] + (token[^2] == 'A' ? 'B' : 'A') + token[^1];

        var response = await factory.CreateClient().GetAsync($"/api/receipts/{edited}");

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task Fixed_expired_receipt_token_returns_404()
    {
        var provider = factory.Services.GetRequiredService<IDataProtectionProvider>();
        var expired = ReceiptEndpoints.Protector(provider).Protect("1", DateTimeOffset.UtcNow.AddMinutes(-1));

        var response = await factory.CreateClient().GetAsync($"/api/receipts/{expired}");

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task Fixed_customer_cannot_share_another_customers_order()
    {
        var alice = await factory.ClientFor("alice");

        var response = await alice.PostAsync("/api/orders/3/share", null);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }
}
