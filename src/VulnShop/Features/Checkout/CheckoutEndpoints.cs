using Microsoft.EntityFrameworkCore;
using VulnShop.Auth;
using VulnShop.Data;

namespace VulnShop.Features.Checkout;

// What the first version of the front end sends: it already shows the price, so it "helpfully" sends it back.
public sealed record VulnerableCartLine(int ProductId, int Quantity, decimal UnitPrice);
public sealed record VulnerableCheckoutRequest(IReadOnlyList<VulnerableCartLine> Items, string ShippingAddress);

// What the fixed endpoint accepts: what the customer wants, never what it costs.
public sealed record CartLine(int ProductId, int Quantity);
public sealed record CheckoutRequest(IReadOnlyList<CartLine> Items, string ShippingAddress);

public sealed record CheckoutResult(int OrderId, decimal Total);

public static class CheckoutEndpoints
{
    public const int MaxLines = 20;
    public const int MaxQuantityPerLine = 10;

    public static void MapVulnerableCheckout(this RouteGroupBuilder group)
    {
        // VULNERABLE (ch01): the client crosses a trust boundary carrying the price, and the server believes it.
        // Threat T1 in docs/threat-model.md (Tampering): unitPrice 0.01 buys a keyboard for one cent.
        // Threat T2 (Tampering): nothing checks the quantity, so a negative line lowers the total of the others.
        group.MapPost("/checkout", async (VulnerableCheckoutRequest request, AppDbContext db, HttpContext http) =>
        {
            var total = request.Items.Sum(i => i.UnitPrice * i.Quantity);

            var order = new Order
            {
                OwnerId = http.User.UserId(),
                Total = total,
                ShippingAddress = request.ShippingAddress,
                CreatedAt = DateTimeOffset.UtcNow,
            };
            db.Orders.Add(order);
            await db.SaveChangesAsync();
            return Results.Ok(new CheckoutResult(order.Id, order.Total));
        });
    }

    public static void MapCheckout(this RouteGroupBuilder group)
    {
        // FIX (ch01): the request says *what* and *how many*. The price comes from our own catalog,
        // and every number that crosses the trust boundary is validated before we use it.
        group.MapPost("/checkout", async (CheckoutRequest request, AppDbContext db, HttpContext http) =>
        {
            if (Validate(request) is { } error)
                return Results.ValidationProblem(error);

            var ids = request.Items.Select(i => i.ProductId).Distinct().ToList();
            var prices = await db.Products
                .Where(p => ids.Contains(p.Id))
                .ToDictionaryAsync(p => p.Id, p => p.Price);

            if (prices.Count != ids.Count)
                return Results.ValidationProblem(new Dictionary<string, string[]>
                {
                    ["items"] = ["One or more products do not exist."],
                });

            var order = new Order
            {
                OwnerId = http.User.UserId(), // T3: the buyer comes from the token, as in chapter 2
                Total = request.Items.Sum(i => prices[i.ProductId] * i.Quantity),
                ShippingAddress = request.ShippingAddress.Trim(),
                CreatedAt = DateTimeOffset.UtcNow,
            };
            db.Orders.Add(order);
            await db.SaveChangesAsync();
            return Results.Ok(new CheckoutResult(order.Id, order.Total));
        });
    }

    private static Dictionary<string, string[]>? Validate(CheckoutRequest request)
    {
        var errors = new Dictionary<string, string[]>();

        if (request.Items is not { Count: > 0 and <= MaxLines })
            errors["items"] = [$"A cart must contain between 1 and {MaxLines} lines."];
        else if (request.Items.Any(i => i.Quantity is < 1 or > MaxQuantityPerLine))
            errors["items"] = [$"Each quantity must be between 1 and {MaxQuantityPerLine}."];

        if (string.IsNullOrWhiteSpace(request.ShippingAddress) || request.ShippingAddress.Length > 200)
            errors["shippingAddress"] = ["A shipping address of at most 200 characters is required."];

        return errors.Count == 0 ? null : errors;
    }
}
