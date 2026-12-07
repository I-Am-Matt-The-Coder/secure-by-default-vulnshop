using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using VulnShop.Data;
using VulnShop.Features.Checkout;
using VulnShop.Features.Orders;

namespace VulnShop.Tests;

/// <summary>
/// VulnShop with short waits, a generous checkout limit and, optionally, a replacement for the fraud provider
/// or the invoice renderer, so a test can make a dependency fail on purpose.
/// </summary>
public class ExceptionalConditionsFactory(IFraudScreening? fraud = null, IInvoiceRenderer? renderer = null) : VulnShopFactory
{
    protected override IReadOnlyDictionary<string, string> Settings => new Dictionary<string, string>
    {
        ["RateLimits:Checkout:PermitLimit"] = "1000",
        ["Fraud:TimeoutMilliseconds"] = "300",
        ["Invoices:SlotWaitMilliseconds"] = "300",
    };

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        base.ConfigureWebHost(builder);
        builder.ConfigureTestServices(services =>
        {
            if (fraud is not null) services.Replace(ServiceDescriptor.Singleton(fraud));
            if (renderer is not null) services.Replace(ServiceDescriptor.Singleton(renderer));
        });
    }
}

/// <summary>The same, booted as Production with the hardened pipeline: the configuration we deploy.</summary>
public sealed class ExceptionalConditionsProductionFactory(IInvoiceRenderer renderer) : ExceptionalConditionsFactory(renderer: renderer)
{
    protected override string EnvironmentName => "Production";
    protected override IReadOnlyDictionary<string, string> Settings => new Dictionary<string, string>(base.Settings)
    {
        ["Jwt:SigningKey"] = "test-only-signing-key-0123456789-0123456789-0123456789",
    };
}

/// <summary>A fraud provider that is down: every call fails the way a network error does.</summary>
public sealed class FraudProviderDown : IFraudScreening
{
    public Task<FraudDecision> ScreenAsync(FraudCheck check, CancellationToken cancellationToken) =>
        throw new HttpRequestException("Connection refused (fraud.example:443)");
}

/// <summary>A fraud provider that never answers: only the caller's deadline ends the wait.</summary>
public sealed class FraudProviderHangs : IFraudScreening
{
    public async Task<FraudDecision> ScreenAsync(FraudCheck check, CancellationToken cancellationToken)
    {
        await Task.Delay(Timeout.Infinite, cancellationToken);
        return FraudDecision.Approve;
    }
}

/// <summary>A PDF engine that fails the first <paramref name="failures"/> times, then works.</summary>
public sealed class FlakyRenderer(int failures) : IInvoiceRenderer
{
    private int _calls;

    public byte[] Render(Order order, string language) =>
        Interlocked.Increment(ref _calls) <= failures
            ? throw new InvalidOperationException("PDF engine: font cache corrupted")
            : new TemplateInvoiceRenderer().Render(order, language);
}

// Chapter 11: mishandling of exceptional conditions.
// Every test gets its own factory, because orders, store credit and render slots are state.
// Seed data: alice = user 1 with orders 1 (49.90, shipped) and 2 (120.00, not shipped); product 1 is a keyboard at 89.00.
public sealed class Ch11ExceptionalConditionsTests
{
    private const string Reshipper = SimulatedFraudProvider.KnownReshipper + ", Unit 7, Dock Road, Felixstowe";

    // The same reshipping address, padded with a "reference number" until it passes VulnShop's 200-character
    // limit but not the provider's 100-character one.
    private static readonly string PaddedReshipper = Reshipper + ", ref " + new string('0', 120 - Reshipper.Length);

    private static object Order(string address) =>
        new { items = new[] { new { productId = 1, quantity = 10 } }, shippingAddress = address };

    // ---------- failing open (CWE-636) ----------

    [Theory]
    [InlineData("/vulnerable/ch11/checkout")]
    [InlineData("/api/checkout")]
    public async Task Both_checkouts_decline_a_known_reshipping_address(string url)
    {
        using var factory = new ExceptionalConditionsFactory();
        var alice = await factory.ClientFor("alice");

        var response = await alice.PostAsJsonAsync(url, Order(Reshipper));

        Assert.Equal(HttpStatusCode.UnprocessableEntity, response.StatusCode);
    }

    [Fact]
    public async Task Vulnerable_checkout_approves_the_reshipper_when_the_provider_refuses_the_request()
    {
        using var factory = new ExceptionalConditionsFactory();
        var alice = await factory.ClientFor("alice");

        var response = await alice.PostAsJsonAsync("/vulnerable/ch11/checkout", Order(PaddedReshipper));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var result = await response.Content.ReadFromJsonAsync<CheckoutResult>();
        Assert.Equal(CheckoutResult.Accepted, result!.Status); // 890.00 of keyboards, on their way to the reshipper
    }

    [Fact]
    public async Task Fixed_checkout_holds_the_order_when_the_provider_refuses_the_request()
    {
        using var factory = new ExceptionalConditionsFactory();
        var alice = await factory.ClientFor("alice");

        var response = await alice.PostAsJsonAsync("/api/checkout", Order(PaddedReshipper));

        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        var result = await response.Content.ReadFromJsonAsync<CheckoutResult>();
        Assert.Equal(CheckoutResult.OnHold, result!.Status);
        Assert.Contains(factory.Logs.GetSnapshot(), r => r.Id.Id == 1601);
    }

    [Fact]
    public async Task Fixed_checkout_holds_the_order_when_the_provider_is_down()
    {
        using var factory = new ExceptionalConditionsFactory(fraud: new FraudProviderDown());
        var alice = await factory.ClientFor("alice");

        var response = await alice.PostAsJsonAsync("/api/checkout", Order("Via Roma 1, Milano"));

        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        Assert.Equal(CheckoutResult.OnHold, (await response.Content.ReadFromJsonAsync<CheckoutResult>())!.Status);
    }

    [Fact]
    public async Task Fixed_checkout_holds_the_order_when_the_provider_does_not_answer_in_time()
    {
        using var factory = new ExceptionalConditionsFactory(fraud: new FraudProviderHangs());
        var alice = await factory.ClientFor("alice");

        var response = await alice.PostAsJsonAsync("/api/checkout", Order("Via Roma 1, Milano"))
            .WaitAsync(TimeSpan.FromSeconds(10)); // the 300 ms deadline ends it, not this safety net

        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        Assert.Equal(CheckoutResult.OnHold, (await response.Content.ReadFromJsonAsync<CheckoutResult>())!.Status);
    }

    [Fact]
    public void Fixed_fraud_decision_defaults_to_review()
    {
        Assert.Equal(FraudDecision.Review, default(FraudDecision));
    }

    // ---------- half a transaction ----------

    private static async Task<decimal> StoreCredit(HttpClient client) =>
        (await client.GetFromJsonAsync<JsonElement>("/api/store-credit")).GetProperty("storeCredit").GetDecimal();

    [Fact]
    public async Task Vulnerable_cancelling_a_shipped_order_refunds_it_on_every_attempt()
    {
        using var factory = new ExceptionalConditionsFactory();
        var alice = await factory.ClientFor("alice");

        for (var attempt = 0; attempt < 3; attempt++)
        {
            var response = await alice.PostAsync("/vulnerable/ch11/orders/1/cancel", null);
            Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode); // "it failed, nothing happened"
        }

        Assert.Equal(3 * 49.90m, await StoreCredit(alice)); // ...and the parcel is still on its way
    }

    [Fact]
    public async Task Fixed_cancelling_a_shipped_order_changes_nothing()
    {
        using var factory = new ExceptionalConditionsFactory();
        var alice = await factory.ClientFor("alice");

        var response = await alice.PostAsync("/api/orders/1/cancel", null);

        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
        Assert.Equal(0m, await StoreCredit(alice));
    }

    [Fact]
    public async Task Fixed_cancelling_an_unshipped_order_refunds_it_once()
    {
        using var factory = new ExceptionalConditionsFactory();
        var alice = await factory.ClientFor("alice");

        var first = await alice.PostAsync("/api/orders/2/cancel", null);
        var second = await alice.PostAsync("/api/orders/2/cancel", null);

        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, second.StatusCode);
        Assert.Equal(120.00m, await StoreCredit(alice));
    }

    [Fact]
    public async Task Fixed_concurrent_cancellations_refund_once()
    {
        using var factory = new ExceptionalConditionsFactory();
        var alice = await factory.ClientFor("alice");

        var responses = await Task.WhenAll(Enumerable.Range(0, 5).Select(_ => alice.PostAsync("/api/orders/2/cancel", null)));

        Assert.Single(responses, r => r.StatusCode == HttpStatusCode.OK);
        Assert.All(responses, r => Assert.Contains(r.StatusCode, new[] { HttpStatusCode.OK, HttpStatusCode.Conflict }));
        Assert.Equal(120.00m, await StoreCredit(alice));
    }

    [Fact]
    public async Task Fixed_cancelling_another_customers_order_is_404()
    {
        using var factory = new ExceptionalConditionsFactory();
        var bob = await factory.ClientFor("bob");

        var response = await bob.PostAsync("/api/orders/2/cancel", null);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    // ---------- the error path that never gives back ----------

    [Fact]
    public async Task Vulnerable_two_failed_invoices_lock_every_invoice()
    {
        using var factory = new ExceptionalConditionsFactory();
        var alice = await factory.ClientFor("alice");
        var bob = await factory.ClientFor("bob");

        Assert.Equal(HttpStatusCode.InternalServerError, (await alice.GetAsync("/vulnerable/ch11/orders/1/invoice?lang=xx")).StatusCode);
        Assert.Equal(HttpStatusCode.InternalServerError, (await alice.GetAsync("/vulnerable/ch11/orders/1/invoice?lang=xx")).StatusCode);

        // Bob did nothing wrong. His invoice is refused anyway, and will be until the app restarts.
        var response = await bob.GetAsync("/vulnerable/ch11/orders/3/invoice");
        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
    }

    [Fact]
    public async Task Fixed_unknown_language_is_a_400_and_holds_no_slot()
    {
        using var factory = new ExceptionalConditionsFactory();
        var alice = await factory.ClientFor("alice");
        var bob = await factory.ClientFor("bob");

        for (var attempt = 0; attempt < 3; attempt++)
            Assert.Equal(HttpStatusCode.BadRequest, (await alice.GetAsync("/api/orders/1/invoice?lang=xx")).StatusCode);

        var response = await bob.GetAsync("/api/orders/3/invoice");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("application/pdf", response.Content.Headers.ContentType?.MediaType);
    }

    [Fact]
    public async Task Fixed_failing_renders_still_release_their_slots()
    {
        using var factory = new ExceptionalConditionsFactory(renderer: new FlakyRenderer(failures: 2));
        var alice = await factory.ClientFor("alice");

        Assert.Equal(HttpStatusCode.InternalServerError, (await alice.GetAsync("/api/orders/1/invoice")).StatusCode);
        Assert.Equal(HttpStatusCode.InternalServerError, (await alice.GetAsync("/api/orders/1/invoice")).StatusCode);

        Assert.Equal(HttpStatusCode.OK, (await alice.GetAsync("/api/orders/1/invoice")).StatusCode);
    }

    // ---------- one place for the unexpected ----------

    [Fact]
    public async Task Fixed_unhandled_exception_is_a_generic_problem_and_a_counted_event()
    {
        using var factory = new ExceptionalConditionsProductionFactory(new FlakyRenderer(failures: 1));
        var alice = await factory.ClientFor("alice");

        var response = await alice.GetAsync("/api/orders/1/invoice");

        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.True(body.TryGetProperty("traceId", out _));
        Assert.DoesNotContain("InvalidOperationException", body.GetRawText());
        Assert.DoesNotContain("font cache", body.GetRawText());

        var unhandled = Assert.Single(factory.Logs.GetSnapshot(), r => r.Id.Id == 1701);
        Assert.Equal("System.InvalidOperationException", unhandled.GetStructuredStateValue("ExceptionType"));
    }
}
