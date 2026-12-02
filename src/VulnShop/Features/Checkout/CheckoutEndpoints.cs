using Microsoft.EntityFrameworkCore;
using VulnShop.Auth;
using VulnShop.Data;
using VulnShop.Features.Coupons;
using VulnShop.Security;

namespace VulnShop.Features.Checkout;

// What the first version of the front end sends: it already shows the price, so it "helpfully" sends it back.
public sealed record VulnerableCartLine(int ProductId, int Quantity, decimal UnitPrice);
public sealed record VulnerableCheckoutRequest(IReadOnlyList<VulnerableCartLine> Items, string ShippingAddress);

// What the fixed endpoint accepts: what the customer wants, never what it costs.
public sealed record CartLine(int ProductId, int Quantity);
// Chapter 7 adds one optional coupon code. One, not a list: stacking is a business decision, not a default.
public sealed record CheckoutRequest(IReadOnlyList<CartLine> Items, string ShippingAddress, string? CouponCode = null);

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
            if (Validate(request.Items, request.ShippingAddress) is { } error)
                return Results.ValidationProblem(error);

            var subtotal = await SubtotalAsync(request.Items, db);
            if (subtotal is null)
                return Results.ValidationProblem(new Dictionary<string, string[]>
                {
                    ["items"] = ["One or more products do not exist."],
                });

            var userId = http.User.UserId(); // T3: the buyer comes from the token, as in chapter 2

            // FIX (ch07): one coupon per order, only if this customer may use it and has not used it yet.
            Coupon? coupon = null;
            if (request.CouponCode is { } code)
            {
                coupon = await CouponRules.FindUsableAsync(db, code, userId);
                if (coupon is null)
                    return Results.ValidationProblem(new Dictionary<string, string[]>
                    {
                        ["couponCode"] = ["This coupon code is not valid."],
                    });
                if (await db.CouponRedemptions.AnyAsync(r => r.CouponId == coupon.Id && r.UserId == userId))
                    return CouponRules.AlreadyUsed();
            }

            var order = new Order
            {
                OwnerId = userId,
                Total = coupon is null ? subtotal.Value : CouponRules.Apply(subtotal.Value, coupon),
                ShippingAddress = request.ShippingAddress.Trim(),
                CreatedAt = DateTimeOffset.UtcNow,
            };
            db.Orders.Add(order);
            if (coupon is not null)
                db.CouponRedemptions.Add(new CouponRedemption { CouponId = coupon.Id, UserId = userId, Order = order });

            try
            {
                // Order and redemption are saved in one transaction: both or neither.
                await db.SaveChangesAsync();
            }
            catch (DbUpdateException) when (coupon is not null)
            {
                // FIX (ch07): a concurrent checkout redeemed the coupon between our check and our insert.
                // The unique index on (CouponId, UserId) refused the second row, and the order is not saved.
                return CouponRules.AlreadyUsed();
            }

            return Results.Ok(new CheckoutResult(order.Id, order.Total));
        })
        // FIX (ch07): a script cannot place thousands of orders (threat T10).
        .RequireRateLimiting(RateLimits.Checkout);
    }

    /// <summary>The cart total from catalog prices, or null if a product does not exist.</summary>
    internal static async Task<decimal?> SubtotalAsync(IReadOnlyList<CartLine> items, AppDbContext db)
    {
        var ids = items.Select(i => i.ProductId).Distinct().ToList();
        var prices = await db.Products
            .Where(p => ids.Contains(p.Id))
            .ToDictionaryAsync(p => p.Id, p => p.Price);

        return prices.Count == ids.Count ? items.Sum(i => prices[i.ProductId] * i.Quantity) : null;
    }

    internal static Dictionary<string, string[]>? Validate(IReadOnlyList<CartLine>? items, string? shippingAddress)
    {
        var errors = new Dictionary<string, string[]>();

        if (items is not { Count: > 0 and <= MaxLines })
            errors["items"] = [$"A cart must contain between 1 and {MaxLines} lines."];
        else if (items.Any(i => i.Quantity is < 1 or > MaxQuantityPerLine))
            errors["items"] = [$"Each quantity must be between 1 and {MaxQuantityPerLine}."];

        if (string.IsNullOrWhiteSpace(shippingAddress) || shippingAddress.Length > 200)
            errors["shippingAddress"] = ["A shipping address of at most 200 characters is required."];

        return errors.Count == 0 ? null : errors;
    }
}
