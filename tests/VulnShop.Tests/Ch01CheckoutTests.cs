using System.Net;
using System.Net.Http.Json;
using System.Text.Json;

namespace VulnShop.Tests;

// Catalog from the seed: product 1 = keyboard 89.00, 2 = USB-C cable 9.90, 3 = mug 12.50.
public sealed class Ch01CheckoutTests(VulnShopFactory factory) : IClassFixture<VulnShopFactory>
{
    // ---------- T1: price tampering ----------

    [Fact]
    public async Task Vulnerable_checkout_accepts_the_price_sent_by_the_client()
    {
        var alice = await factory.ClientFor("alice");

        var response = await alice.PostAsJsonAsync("/vulnerable/ch01/checkout", new
        {
            items = new[] { new { productId = 1, quantity = 1, unitPrice = 0.01m } },
            shippingAddress = "Via Roma 1, Milano",
        });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var result = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(0.01m, result.GetProperty("total").GetDecimal()); // a keyboard for one cent
    }

    [Fact]
    public async Task Fixed_checkout_prices_items_from_the_catalog()
    {
        var alice = await factory.ClientFor("alice");

        // The attacker still sends unitPrice. The fixed request type has no such property, so it is ignored.
        var response = await alice.PostAsJsonAsync("/api/checkout", new
        {
            items = new[]
            {
                new { productId = 1, quantity = 1, unitPrice = 0.01m },
                new { productId = 3, quantity = 2, unitPrice = 0.01m },
            },
            shippingAddress = "Via Roma 1, Milano",
        });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var result = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(89.00m + 2 * 12.50m, result.GetProperty("total").GetDecimal());
    }

    // ---------- T2: quantity tampering ----------

    [Fact]
    public async Task Vulnerable_checkout_lets_a_negative_line_cancel_the_bill()
    {
        var alice = await factory.ClientFor("alice");

        var response = await alice.PostAsJsonAsync("/vulnerable/ch01/checkout", new
        {
            items = new[]
            {
                new { productId = 1, quantity = 1, unitPrice = 89.00m },
                new { productId = 2, quantity = -9, unitPrice = 9.90m },
            },
            shippingAddress = "Via Roma 1, Milano",
        });

        var result = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.True(result.GetProperty("total").GetDecimal() < 0.00m); // the shop now owes alice money
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-9)]
    [InlineData(11)]
    [InlineData(int.MaxValue)]
    public async Task Fixed_checkout_rejects_out_of_range_quantities(int quantity)
    {
        var alice = await factory.ClientFor("alice");

        var response = await alice.PostAsJsonAsync("/api/checkout", new
        {
            items = new[] { new { productId = 1, quantity = 1 }, new { productId = 2, quantity } },
            shippingAddress = "Via Roma 1, Milano",
        });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Fixed_checkout_rejects_unknown_products()
    {
        var alice = await factory.ClientFor("alice");

        var response = await alice.PostAsJsonAsync("/api/checkout", new
        {
            items = new[] { new { productId = 999, quantity = 1 } },
            shippingAddress = "Via Roma 1, Milano",
        });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Fixed_checkout_rejects_an_empty_cart()
    {
        var alice = await factory.ClientFor("alice");

        var response = await alice.PostAsJsonAsync("/api/checkout", new
        {
            items = Array.Empty<object>(),
            shippingAddress = "Via Roma 1, Milano",
        });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    // ---------- T3: ordering on behalf of someone else ----------

    [Fact]
    public async Task Fixed_checkout_assigns_the_order_to_the_caller()
    {
        var bob = await factory.ClientFor("bob");

        // ownerId in the body is not part of CheckoutRequest: the buyer is whoever holds the token.
        var response = await bob.PostAsJsonAsync("/api/checkout", new
        {
            ownerId = 1,
            items = new[] { new { productId = 2, quantity = 1 } },
            shippingAddress = "Corso Italia 9, Torino",
        });
        var orderId = (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("orderId").GetInt32();

        var order = await bob.GetFromJsonAsync<JsonElement>($"/api/orders/{orderId}");
        Assert.Equal(2, order.GetProperty("ownerId").GetInt32()); // bob's user id
    }
}
