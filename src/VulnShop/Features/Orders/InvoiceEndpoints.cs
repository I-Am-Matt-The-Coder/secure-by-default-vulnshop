using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using VulnShop.Auth;
using VulnShop.Data;

namespace VulnShop.Features.Orders;

// Chapter 11: customers download a PDF invoice. The PDF engine is licensed for two concurrent renders.

public interface IInvoiceRenderer
{
    byte[] Render(Order order, string language);
}

/// <summary>A stand-in for the PDF engine: one template per language, looked up by key.</summary>
public sealed class TemplateInvoiceRenderer : IInvoiceRenderer
{
    public static readonly IReadOnlyDictionary<string, string> Titles = new Dictionary<string, string>
    {
        ["en"] = "Invoice",
        ["it"] = "Fattura",
    };

    // An unknown language throws KeyNotFoundException, exactly like a missing template file would.
    public byte[] Render(Order order, string language) =>
        Encoding.UTF8.GetBytes($"%PDF-1.7\n{Titles[language]} #{order.Id}\nTotal: {order.Total:0.00}\n%%EOF\n");
}

/// <summary>The two licensed render slots. VulnShop keeps one pool per route group, so the attack on
/// the vulnerable route doesn't take the fixed one down with it.</summary>
public sealed class InvoiceRenderSlots
{
    public const string Vulnerable = "invoices-vulnerable";
    public const string Fixed = "invoices-fixed";

    public SemaphoreSlim Slots { get; } = new(2, 2);
}

public sealed class InvoiceOptions
{
    public const string Section = "Invoices";

    /// <summary>How long a request waits for a free render slot before it gives up with 503.</summary>
    public int SlotWaitMilliseconds { get; set; } = 2000;
}

public static class InvoiceEndpoints
{
    public static void MapVulnerableInvoices(this RouteGroupBuilder group)
    {
        group.MapGet("/orders/{id:int}/invoice", async (int id, string? lang, AppDbContext db, HttpContext http,
            IInvoiceRenderer renderer, [FromKeyedServices(InvoiceRenderSlots.Vulnerable)] InvoiceRenderSlots pool,
            IOptions<InvoiceOptions> options) =>
        {
            var userId = http.User.UserId();
            var order = await db.Orders.SingleOrDefaultAsync(o => o.Id == id && o.OwnerId == userId);
            if (order is null) return Results.NotFound();

            if (!await pool.Slots.WaitAsync(options.Value.SlotWaitMilliseconds)) return Busy(http);

            // VULNERABLE (ch11): the slot is released only on the happy path. When Render throws
            // (an unknown ?lang=, a broken template), the slot is gone until the app restarts.
            // Two bad requests, from anyone, and every invoice for every customer answers 503.
            var pdf = renderer.Render(order, lang ?? "en");
            pool.Slots.Release();

            return Results.File(pdf, "application/pdf", $"invoice-{order.Id}.pdf");
        });
    }

    public static void MapInvoices(this RouteGroupBuilder group)
    {
        group.MapGet("/orders/{id:int}/invoice", async (int id, string? lang, AppDbContext db, HttpContext http,
            IInvoiceRenderer renderer, [FromKeyedServices(InvoiceRenderSlots.Fixed)] InvoiceRenderSlots pool,
            IOptions<InvoiceOptions> options) =>
        {
            // FIX (ch11): validate at the edge. An unknown language is the caller's mistake: 400, not 500.
            var language = lang ?? "en";
            if (!TemplateInvoiceRenderer.Titles.ContainsKey(language))
                return Results.ValidationProblem(new Dictionary<string, string[]>
                {
                    ["lang"] = [$"Supported languages: {string.Join(", ", TemplateInvoiceRenderer.Titles.Keys)}."],
                });

            var userId = http.User.UserId();
            var order = await db.Orders.AsNoTracking().SingleOrDefaultAsync(o => o.Id == id && o.OwnerId == userId);
            if (order is null) return Results.NotFound();

            // FIX (ch11): a bounded wait that also ends when the client goes away...
            if (!await pool.Slots.WaitAsync(options.Value.SlotWaitMilliseconds, http.RequestAborted)) return Busy(http);
            try
            {
                return Results.File(renderer.Render(order, language), "application/pdf", $"invoice-{order.Id}.pdf");
            }
            finally
            {
                // ...and a release that runs on every path, including the ones we didn't think of.
                pool.Slots.Release();
            }
        });
    }

    private static IResult Busy(HttpContext http)
    {
        http.Response.Headers.RetryAfter = "5";
        return Results.Problem(statusCode: StatusCodes.Status503ServiceUnavailable,
            title: "Invoices are busy right now. Try again in a few seconds.");
    }
}
