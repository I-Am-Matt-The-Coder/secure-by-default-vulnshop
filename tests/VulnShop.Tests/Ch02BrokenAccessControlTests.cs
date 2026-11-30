using System.Net;
using System.Net.Http.Json;
using System.Text.Json;

namespace VulnShop.Tests;

// Order ids from the seed: 1 and 2 belong to alice, 3 belongs to bob.
public sealed class Ch02BrokenAccessControlTests(VulnShopFactory factory) : IClassFixture<VulnShopFactory>
{
    // ---------- IDOR ----------

    [Fact]
    public async Task Vulnerable_customer_can_read_another_customers_order()
    {
        var alice = await factory.ClientFor("alice");

        var response = await alice.GetAsync("/vulnerable/ch02/orders/3");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var order = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("Corso Italia 9, Torino", order.GetProperty("shippingAddress").GetString()); // bob's address leaked
    }

    [Fact]
    public async Task Vulnerable_customer_can_list_another_customers_orders()
    {
        var alice = await factory.ClientFor("alice");

        var orders = await alice.GetFromJsonAsync<JsonElement[]>("/vulnerable/ch02/orders?ownerId=2");

        Assert.NotEmpty(orders!);
    }

    [Fact]
    public async Task Fixed_customer_gets_404_for_another_customers_order()
    {
        var alice = await factory.ClientFor("alice");

        var response = await alice.GetAsync("/api/orders/3");

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task Fixed_customer_can_read_own_order()
    {
        var alice = await factory.ClientFor("alice");

        var response = await alice.GetAsync("/api/orders/1");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task Fixed_order_list_ignores_ownerId_from_query_string()
    {
        var alice = await factory.ClientFor("alice");

        var orders = await alice.GetFromJsonAsync<JsonElement[]>("/api/orders?ownerId=2");

        Assert.Equal(2, orders!.Length);
        Assert.All(orders, o => Assert.Equal(1, o.GetProperty("ownerId").GetInt32()));
    }

    [Fact]
    public async Task Fixed_admin_can_read_any_order()
    {
        var admin = await factory.ClientFor("admin");

        var response = await admin.GetAsync("/api/orders/3");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    // ---------- Missing function-level access control ----------

    [Fact]
    public async Task Vulnerable_customer_can_call_admin_endpoint()
    {
        var bob = await factory.ClientFor("bob");

        var response = await bob.GetAsync("/vulnerable/ch02/admin/users");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task Fixed_customer_is_forbidden_on_admin_endpoint()
    {
        var bob = await factory.ClientFor("bob");

        var response = await bob.GetAsync("/api/admin/users");

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task Fixed_admin_can_call_admin_endpoint()
    {
        var admin = await factory.ClientFor("admin");

        var response = await admin.GetAsync("/api/admin/users");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Theory]
    [InlineData("/api/orders/1")]
    [InlineData("/api/admin/users")]
    [InlineData("/vulnerable/ch02/orders/1")]
    public async Task Anonymous_requests_are_rejected_by_the_fallback_policy(string url)
    {
        var anonymous = factory.CreateClient();

        var response = await anonymous.GetAsync(url);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    // ---------- SSRF ----------

    [Fact]
    public async Task Vulnerable_image_import_fetches_cloud_metadata_and_echoes_it()
    {
        var alice = await factory.ClientFor("alice");

        var response = await alice.PostAsJsonAsync("/vulnerable/ch02/products/import-image",
            new { url = "http://169.254.169.254/latest/meta-data/iam/security-credentials/web-role" });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains(factory.NaiveOutbound.Requests, u => u.Host == "169.254.169.254");
        Assert.Contains("SecretAccessKey", await response.Content.ReadAsStringAsync());
    }

    [Theory]
    [InlineData("http://169.254.169.254/latest/meta-data/")] // not https, and an IP literal
    [InlineData("https://169.254.169.254/latest/meta-data/")] // IP literal
    [InlineData("https://localhost/internal")] // not on the allowlist
    [InlineData("https://images.unsplash.com:8443/x.png")] // non-default port
    [InlineData("https://user:pass@images.unsplash.com/x.png")] // credentials in the URL
    [InlineData("file:///etc/passwd")]
    [InlineData("not a url")]
    public async Task Fixed_image_import_rejects_disallowed_urls_before_any_request(string url)
    {
        var alice = await factory.ClientFor("alice");

        var response = await alice.PostAsJsonAsync("/api/products/import-image", new { url });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }
}
