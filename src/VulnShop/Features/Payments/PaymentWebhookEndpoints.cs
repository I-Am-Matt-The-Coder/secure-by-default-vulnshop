using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using VulnShop.Data;
using VulnShop.Security;

namespace VulnShop.Features.Payments;

/// <summary>An event from the payment provider, e.g. "payment.succeeded" for order 3, amount 15.50.</summary>
public sealed record PaymentEvent(string Id, string Type, int OrderId, decimal Amount);

/// <summary>
/// The payment provider calls this endpoint when a customer pays. It is anonymous by necessity:
/// the provider has no VulnShop token. So the request itself must prove where it comes from.
/// </summary>
public static class PaymentWebhookEndpoints
{
    public const string SecretKey = "Payments:WebhookSecret";

    // VULNERABLE (ch09): anyone who knows the URL can say "order 3 is paid", and the shop believes it.
    // No signature, no timestamp, no check that the amount matches the order, no protection against replays.
    public static void MapVulnerablePaymentWebhook(this RouteGroupBuilder group) =>
        group.MapPost("/webhooks/payments", async (PaymentEvent evt, AppDbContext db, TimeProvider clock) =>
        {
            if (evt.Type != "payment.succeeded") return Results.Ok();

            var order = await db.Orders.FindAsync(evt.OrderId);
            if (order is null) return Results.NotFound();

            order.PaidAt = clock.GetUtcNow();
            await db.SaveChangesAsync();
            return Results.Ok();
        }).AllowAnonymous();

    public static void MapPaymentWebhook(this RouteGroupBuilder group) =>
        group.MapPost("/webhooks/payments", async (HttpRequest request, AppDbContext db, IConfiguration config,
            TimeProvider clock, SecurityEvents events) =>
        {

            // FIX (ch09): no secret configured means no payments accepted. Fail closed, never "skip the check".
            if (config[SecretKey] is not { Length: >= 32 } secret)
            {
                events.WebhookSecretMissing("payments"); // FIX (ch10): a Critical event, and a page for whoever is on call.
                return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
            }

            // FIX (ch09): verify the raw body, byte for byte, before parsing anything.
            using var reader = new StreamReader(request.Body);
            var body = await reader.ReadToEndAsync();
            var now = clock.GetUtcNow();
            if (!WebhookSignature.IsValid(request.Headers[WebhookSignature.HeaderName], body, secret, now))
            {
                events.WebhookSignatureRejected("payments");
                return Results.Unauthorized();
            }

            PaymentEvent? evt;
            try { evt = JsonSerializer.Deserialize<PaymentEvent>(body, JsonSerializerOptions.Web); }
            catch (JsonException) { return Results.BadRequest(); }
            if (evt is null || string.IsNullOrEmpty(evt.Id)) return Results.BadRequest();
            if (evt.Type != "payment.succeeded") return Results.Ok();

            var order = await db.Orders.FindAsync(evt.OrderId);
            // FIX (ch09): a genuine event can still be about the wrong thing. The amount must match the order.
            if (order is null || order.Total != evt.Amount)
            {
                events.WebhookEventMismatch(evt.Id, evt.OrderId);
                return Results.UnprocessableEntity();
            }

            // FIX (ch09): each event id is processed once. The unique index decides, even under concurrency.
            db.ProcessedWebhookEvents.Add(new ProcessedWebhookEvent { EventId = evt.Id, ReceivedAt = now });
            order.PaidAt ??= now;
            try
            {
                await db.SaveChangesAsync();
            }
            catch (DbUpdateException)
            {
                return Results.Ok(); // already processed: acknowledge, so the provider stops retrying
            }
            return Results.Ok();
        }).AllowAnonymous();
}
