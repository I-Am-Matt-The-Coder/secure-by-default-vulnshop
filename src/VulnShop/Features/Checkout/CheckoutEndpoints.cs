using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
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

// Chapter 11 adds the status: "accepted", or "on_hold" while a person reviews the order.
public sealed record CheckoutResult(int OrderId, decimal Total, string Status = CheckoutResult.Accepted)
{
    public const string Accepted = "accepted";
    public const string OnHold = "on_hold";
}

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

    public static void MapVulnerableScreenedCheckout(this RouteGroupBuilder group)
    {
        // The chapter 1 checkout with the fraud check added in chapter 11 (coupons left out to keep it short).
        group.MapPost("/checkout", async (CheckoutRequest request, AppDbContext db, HttpContext http,
            IFraudScreening fraud, ILoggerFactory loggers) =>
        {
            if (Validate(request.Items, request.ShippingAddress) is { } error)
                return Results.ValidationProblem(error);

            var subtotal = await SubtotalAsync(request.Items, db);
            if (subtotal is null) return Results.ValidationProblem(UnknownProducts);

            var userId = http.User.UserId();
            var address = request.ShippingAddress.Trim();

            FraudDecision decision;
            try
            {
                decision = await fraud.ScreenAsync(new FraudCheck(userId, subtotal.Value, address), http.RequestAborted);
            }
            catch (Exception ex)
            {
                // VULNERABLE (ch11): "never lose a sale because the fraud provider is down". Any exception,
                // including the one an attacker can cause on purpose, approves the order. This is failing open.
                loggers.CreateLogger("VulnShop.Checkout").LogWarning(ex, "Fraud screening failed, approving the order anyway");
                decision = FraudDecision.Approve;
            }

            if (decision == FraudDecision.Decline) return Declined();

            var order = new Order
            {
                OwnerId = userId,
                Total = subtotal.Value,
                ShippingAddress = address,
                CreatedAt = DateTimeOffset.UtcNow,
                OnHold = decision == FraudDecision.Review,
            };
            db.Orders.Add(order);
            await db.SaveChangesAsync();
            return Results.Ok(new CheckoutResult(order.Id, order.Total,
                order.OnHold ? CheckoutResult.OnHold : CheckoutResult.Accepted));
        });
    }

    private static Dictionary<string, string[]> UnknownProducts => new()
    {
        ["items"] = ["One or more products do not exist."],
    };

    private static IResult Declined() =>
        Results.Problem(statusCode: StatusCodes.Status422UnprocessableEntity, title: "We could not accept this order.");

    public static void MapCheckout(this RouteGroupBuilder group)
    {
        // FIX (ch01): the request says *what* and *how many*. The price comes from our own catalog,
        // and every number that crosses the trust boundary is validated before we use it.
        group.MapPost("/checkout", async (CheckoutRequest request, AppDbContext db, HttpContext http,
            IFraudScreening fraud, IOptions<FraudOptions> fraudOptions, SecurityEvents events) =>
        {
            if (Validate(request.Items, request.ShippingAddress) is { } error)
                return Results.ValidationProblem(error);

            var subtotal = await SubtotalAsync(request.Items, db);
            if (subtotal is null) return Results.ValidationProblem(UnknownProducts);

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

            var total = coupon is null ? subtotal.Value : CouponRules.Apply(subtotal.Value, coupon);
            var address = request.ShippingAddress.Trim();

            // FIX (ch11): fail closed. If the fraud provider can't answer, the order waits for a person; it is not approved.
            var decision = await fraud.ScreenOrHoldAsync(new FraudCheck(userId, total, address),
                TimeSpan.FromMilliseconds(fraudOptions.Value.TimeoutMilliseconds), events, http.RequestAborted);
            if (decision == FraudDecision.Decline) return Declined();

            var order = new Order
            {
                OwnerId = userId,
                Total = total,
                ShippingAddress = address,
                CreatedAt = DateTimeOffset.UtcNow,
                // Anything but an explicit Approve holds the order.
                OnHold = decision != FraudDecision.Approve,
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

            return order.OnHold
                ? Results.Accepted($"/api/orders/{order.Id}", new CheckoutResult(order.Id, order.Total, CheckoutResult.OnHold))
                : Results.Ok(new CheckoutResult(order.Id, order.Total));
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
