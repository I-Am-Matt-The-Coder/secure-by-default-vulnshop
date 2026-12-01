using System.Net;
using System.Net.Http.Json;
using System.Text.Json;

namespace VulnShop.Tests;

/// <summary>
/// Chapter 7 tests count requests and coupon redemptions, so each test gets a fresh app and database.
/// The limits are configurable: the defaults are generous, the rate-limit tests make them tiny.
/// </summary>
public sealed class InsecureDesignFactory(int checkoutLimit = 1000, int couponCheckLimit = 1000) : VulnShopFactory
{
    protected override IReadOnlyDictionary<string, string> Settings => new Dictionary<string, string>
    {
        ["RateLimits:Checkout:PermitLimit"] = checkoutLimit.ToString(),
        ["RateLimits:Checkout:WindowSeconds"] = "60",
        ["RateLimits:CouponCheck:PermitLimit"] = couponCheckLimit.ToString(),
        ["RateLimits:CouponCheck:WindowSeconds"] = "60",
    };
}

// Catalog from the seed: product 1 = keyboard 89.00. Coupons: WELCOME10 (10%, everybody), VIP-4821 (50%, bob only).
public sealed class Ch07InsecureDesignTests
{
    private static object Cart(params string[] coupons) => new
    {
        items = new[] { new { productId = 1, quantity = 1 } },
        shippingAddress = "Via Roma 1, Milano",
        couponCodes = coupons,
    };

    private static object FixedCart(string? coupon) => new
    {
        items = new[] { new { productId = 1, quantity = 1 } },
        shippingAddress = "Via Roma 1, Milano",
        couponCode = coupon,
    };

    private static async Task<decimal> TotalOf(HttpResponseMessage response) =>
        (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("total").GetDecimal();

    // ---------- T18: coupon stacking and reuse ----------

    [Fact]
    public async Task Vulnerable_checkout_stacks_one_coupon_until_the_order_is_free()
    {
        using var factory = new InsecureDesignFactory();
        var alice = await factory.ClientFor("alice");

        var response = await alice.PostAsJsonAsync("/vulnerable/ch07/checkout",
            Cart(Enumerable.Repeat("WELCOME10", 10).ToArray()));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(0m, await TotalOf(response)); // a keyboard for nothing
    }

    [Fact]
    public async Task Vulnerable_checkout_accepts_a_once_per_customer_coupon_every_time()
    {
        using var factory = new InsecureDesignFactory();
        var alice = await factory.ClientFor("alice");

        for (var i = 0; i < 3; i++)
        {
            var response = await alice.PostAsJsonAsync("/vulnerable/ch07/checkout", Cart("WELCOME10"));
            Assert.Equal(80.10m, await TotalOf(response));
        }
    }

    [Fact]
    public async Task Fixed_checkout_applies_a_coupon_once_per_customer()
    {
        using var factory = new InsecureDesignFactory();
        var alice = await factory.ClientFor("alice");

        var first = await alice.PostAsJsonAsync("/api/checkout", FixedCart("WELCOME10"));
        var second = await alice.PostAsJsonAsync("/api/checkout", FixedCart("WELCOME10"));

        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        Assert.Equal(80.10m, await TotalOf(first));
        Assert.Equal(HttpStatusCode.Conflict, second.StatusCode);
    }

    [Fact]
    public async Task Fixed_checkout_ignores_a_list_of_coupons()
    {
        using var factory = new InsecureDesignFactory();
        var alice = await factory.ClientFor("alice");

        // couponCodes is not part of CheckoutRequest: the stacking payload buys a full-price keyboard.
        var response = await alice.PostAsJsonAsync("/api/checkout", Cart(Enumerable.Repeat("WELCOME10", 10).ToArray()));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(89.00m, await TotalOf(response));
    }

    [Fact]
    public async Task Fixed_concurrent_checkouts_redeem_a_coupon_only_once()
    {
        using var factory = new InsecureDesignFactory();
        var alice = await factory.ClientFor("alice");

        // Ten checkouts at the same instant: the "already used?" check passes for all of them,
        // so only the unique index on (CouponId, UserId) can stop the other nine.
        var responses = await Task.WhenAll(Enumerable.Range(0, 10)
            .Select(_ => alice.PostAsJsonAsync("/api/checkout", FixedCart("WELCOME10"))));

        Assert.Single(responses, r => r.StatusCode == HttpStatusCode.OK);
        Assert.All(responses.Where(r => r.StatusCode != HttpStatusCode.OK),
            r => Assert.Equal(HttpStatusCode.Conflict, r.StatusCode));
    }

    // ---------- T19: personal coupons and the coupon oracle ----------

    [Fact]
    public async Task Vulnerable_checkout_accepts_another_customers_personal_coupon()
    {
        using var factory = new InsecureDesignFactory();
        var alice = await factory.ClientFor("alice");

        var response = await alice.PostAsJsonAsync("/vulnerable/ch07/checkout", Cart("VIP-4821"));

        Assert.Equal(44.50m, await TotalOf(response)); // bob's 50% coupon, used by alice
    }

    [Fact]
    public async Task Vulnerable_coupon_check_answers_every_guess_without_a_limit()
    {
        using var factory = new InsecureDesignFactory(couponCheckLimit: 5);
        var alice = await factory.ClientFor("alice");

        // A slice of the 10,000 possible VIP codes, ending with the real one.
        var statuses = new List<HttpStatusCode>();
        for (var n = 4800; n <= 4821; n++)
            statuses.Add((await alice.GetAsync($"/vulnerable/ch07/coupons/VIP-{n}")).StatusCode);

        Assert.DoesNotContain(HttpStatusCode.TooManyRequests, statuses);
        Assert.Equal(HttpStatusCode.OK, statuses[^1]);
    }

    [Fact]
    public async Task Fixed_checkout_rejects_another_customers_personal_coupon()
    {
        using var factory = new InsecureDesignFactory();
        var alice = await factory.ClientFor("alice");
        var bob = await factory.ClientFor("bob");

        var aliceTry = await alice.PostAsJsonAsync("/api/checkout", FixedCart("VIP-4821"));
        var bobTry = await bob.PostAsJsonAsync("/api/checkout", FixedCart("VIP-4821"));

        Assert.Equal(HttpStatusCode.BadRequest, aliceTry.StatusCode);
        Assert.Equal(HttpStatusCode.OK, bobTry.StatusCode);
        Assert.Equal(44.50m, await TotalOf(bobTry));
    }

    [Fact]
    public async Task Fixed_coupon_check_hides_another_customers_coupon()
    {
        using var factory = new InsecureDesignFactory();
        var alice = await factory.ClientFor("alice");

        var response = await alice.GetAsync("/api/coupons/VIP-4821");

        // Exactly what a code that does not exist returns.
        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task Fixed_coupon_check_is_rate_limited_per_user()
    {
        using var factory = new InsecureDesignFactory(couponCheckLimit: 5);
        var alice = await factory.ClientFor("alice");
        var bob = await factory.ClientFor("bob");

        for (var n = 0; n < 5; n++)
            Assert.Equal(HttpStatusCode.NotFound, (await alice.GetAsync($"/api/coupons/VIP-{n:0000}")).StatusCode);

        var sixth = await alice.GetAsync("/api/coupons/VIP-0005");
        var bobsFirst = await bob.GetAsync("/api/coupons/VIP-4821");

        Assert.Equal(HttpStatusCode.TooManyRequests, sixth.StatusCode);
        Assert.True(sixth.Headers.RetryAfter is not null, "A 429 should tell the client when to retry.");
        Assert.Equal(HttpStatusCode.OK, bobsFirst.StatusCode); // alice's bucket is not bob's
    }

    // ---------- T10: order flooding ----------

    [Fact]
    public async Task Vulnerable_checkout_has_no_rate_limit()
    {
        using var factory = new InsecureDesignFactory(checkoutLimit: 3);
        var alice = await factory.ClientFor("alice");

        for (var i = 0; i < 10; i++)
        {
            var response = await alice.PostAsJsonAsync("/vulnerable/ch07/checkout", Cart());
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }
    }

    [Fact]
    public async Task Fixed_checkout_is_rate_limited_per_user()
    {
        using var factory = new InsecureDesignFactory(checkoutLimit: 3);
        var alice = await factory.ClientFor("alice");
        var bob = await factory.ClientFor("bob");

        for (var i = 0; i < 3; i++)
            Assert.Equal(HttpStatusCode.OK, (await alice.PostAsJsonAsync("/api/checkout", FixedCart(null))).StatusCode);

        var fourth = await alice.PostAsJsonAsync("/api/checkout", FixedCart(null));
        var bobsFirst = await bob.PostAsJsonAsync("/api/checkout", FixedCart(null));

        Assert.Equal(HttpStatusCode.TooManyRequests, fourth.StatusCode);
        Assert.Equal(HttpStatusCode.OK, bobsFirst.StatusCode);
    }
}
