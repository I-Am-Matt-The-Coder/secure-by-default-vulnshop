using System.Net;
using Microsoft.Extensions.Options;

namespace VulnShop.Tests;

/// <summary>VulnShop in Production with Hardening:Enabled=false: the configuration we break in chapter 3.</summary>
public sealed class MisconfiguredProductionFactory : VulnShopFactory
{
    protected override string EnvironmentName => "Production";
    protected override IReadOnlyDictionary<string, string> Settings => new Dictionary<string, string>
    {
        ["Jwt:SigningKey"] = "test-only-signing-key-0123456789-0123456789-0123456789",
        ["Hardening:Enabled"] = "false",
    };
}

/// <summary>VulnShop in Production with the chapter 3 fixes (the default configuration).</summary>
public sealed class HardenedProductionFactory : VulnShopFactory
{
    protected override string EnvironmentName => "Production";
    protected override IReadOnlyDictionary<string, string> Settings => new Dictionary<string, string>
    {
        ["Jwt:SigningKey"] = "test-only-signing-key-0123456789-0123456789-0123456789",
    };
}

public sealed class Ch03MisconfiguredTests(MisconfiguredProductionFactory factory) : IClassFixture<MisconfiguredProductionFactory>
{
    [Fact]
    public async Task Vulnerable_error_response_leaks_the_stack_trace()
    {
        var client = factory.CreateClient();

        var response = await client.GetAsync("/api/products?sort=cheapest");

        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        var body = await response.Content.ReadAsStringAsync();
        Assert.Contains("System.ArgumentException", body);
        Assert.Contains("VulnShop.Features.Products.CatalogEndpoints", body); // our code, in the attacker's terminal
    }

    [Fact]
    public async Task Vulnerable_openapi_document_is_public_and_lists_internal_routes()
    {
        var client = factory.CreateClient();

        var response = await client.GetAsync("/openapi/v1.json");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var document = await response.Content.ReadAsStringAsync();
        Assert.Contains("/internal/diagnostics", document);
        Assert.Contains("/vulnerable/ch02/admin/users", document);
    }

    [Fact]
    public async Task Vulnerable_cors_reflects_any_origin_with_credentials()
    {
        var client = factory.CreateClient();

        var response = await client.SendAsync(Preflight("https://evil.example"));

        Assert.Equal("https://evil.example", response.Headers.GetValues("Access-Control-Allow-Origin").Single());
        Assert.Equal("true", response.Headers.GetValues("Access-Control-Allow-Credentials").Single());
    }

    [Fact]
    public async Task Vulnerable_responses_have_no_security_headers()
    {
        var client = factory.CreateClient();

        var response = await client.GetAsync("/api/products");

        Assert.False(response.Headers.Contains("X-Content-Type-Options"));
        Assert.False(response.Headers.Contains("Content-Security-Policy"));
    }

    internal static HttpRequestMessage Preflight(string origin)
    {
        var request = new HttpRequestMessage(HttpMethod.Options, "/api/orders");
        request.Headers.Add("Origin", origin);
        request.Headers.Add("Access-Control-Request-Method", "GET");
        request.Headers.Add("Access-Control-Request-Headers", "authorization");
        return request;
    }
}

public sealed class Ch03HardenedTests(HardenedProductionFactory factory) : IClassFixture<HardenedProductionFactory>
{
    [Fact]
    public async Task Fixed_error_response_is_a_generic_problem_details()
    {
        var client = factory.CreateClient();

        var response = await client.GetAsync("/api/products?sort=cheapest");

        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        var body = await response.Content.ReadAsStringAsync();
        Assert.DoesNotContain("ArgumentException", body);
        Assert.DoesNotContain("VulnShop.", body);
    }

    [Fact]
    public async Task Fixed_error_response_still_has_security_headers()
    {
        var client = factory.CreateClient();

        var response = await client.GetAsync("/api/products?sort=cheapest");

        Assert.Equal("nosniff", response.Headers.GetValues("X-Content-Type-Options").Single());
    }

    [Theory]
    [InlineData("/openapi/v1.json")]
    [InlineData("/internal/diagnostics")]
    public async Task Fixed_developer_tooling_does_not_exist_in_production(string url)
    {
        var client = factory.CreateClient();

        var response = await client.GetAsync(url);

        // 401, not 404: the route does not exist, so the fallback policy answers first. Either way, no document.
        Assert.Contains(response.StatusCode, new[] { HttpStatusCode.NotFound, HttpStatusCode.Unauthorized });
        Assert.DoesNotContain("openapi", await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Fixed_cors_ignores_unknown_origins()
    {
        var client = factory.CreateClient();

        var response = await client.SendAsync(Ch03MisconfiguredTests.Preflight("https://evil.example"));

        Assert.False(response.Headers.Contains("Access-Control-Allow-Origin"));
    }

    [Fact]
    public async Task Fixed_cors_allows_the_shop_front_end_without_credentials()
    {
        var client = factory.CreateClient();

        var response = await client.SendAsync(Ch03MisconfiguredTests.Preflight("https://shop.vulnshop.test"));

        Assert.Equal("https://shop.vulnshop.test", response.Headers.GetValues("Access-Control-Allow-Origin").Single());
        Assert.False(response.Headers.Contains("Access-Control-Allow-Credentials"));
    }

    [Fact]
    public async Task Fixed_responses_carry_security_headers()
    {
        var client = factory.CreateClient();

        var response = await client.GetAsync("/api/products");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("nosniff", response.Headers.GetValues("X-Content-Type-Options").Single());
        Assert.Equal("no-referrer", response.Headers.GetValues("Referrer-Policy").Single());
        Assert.Equal("default-src 'none'; frame-ancestors 'none'", response.Headers.GetValues("Content-Security-Policy").Single());
    }

    [Fact]
    public async Task Fixed_https_responses_carry_hsts()
    {
        var client = factory.CreateClient(new() { BaseAddress = new Uri("https://shop.vulnshop.test") });

        var response = await client.GetAsync("/api/products");

        Assert.Equal("max-age=31536000; includeSubDomains", response.Headers.GetValues("Strict-Transport-Security").Single());
    }
}

public sealed class Ch03StartupValidationTests
{
    private sealed class WildcardOriginFactory : VulnShopFactory
    {
        protected override string EnvironmentName => "Production";
        protected override IReadOnlyDictionary<string, string> Settings => new Dictionary<string, string>
        {
            ["Jwt:SigningKey"] = "test-only-signing-key-0123456789-0123456789-0123456789",
            ["Hardening:AllowedOrigins:0"] = "*",
        };
    }

    [Fact]
    public void Fixed_app_refuses_to_start_in_production_with_a_wildcard_origin()
    {
        using var factory = new WildcardOriginFactory();

        var error = Assert.Throws<OptionsValidationException>(() => factory.CreateClient());

        Assert.Contains("'*' is not allowed", error.Message);
    }
}
