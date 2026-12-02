using Microsoft.EntityFrameworkCore;
using VulnShop.Auth;
using VulnShop.Data;
using VulnShop.Features.Checkout;
using VulnShop.Security;

namespace VulnShop.Features.Coupons;

// What the first version of the coupon feature accepts: a list, "in case marketing wants combos one day".
public sealed record VulnerableCouponCheckoutRequest(
    IReadOnlyList<CartLine> Items, string ShippingAddress, IReadOnlyList<string>? CouponCodes);

public sealed record CouponDto(string Code, int PercentOff);

public static class CouponRules
{
    /// <summary>
    /// The coupon with this code, if this customer may use it: unassigned coupons are for everybody,
    /// assigned ones only for their owner. Anything else looks exactly like a code that does not exist.
    /// </summary>
    public static Task<Coupon?> FindUsableAsync(AppDbContext db, string code, int userId) =>
        db.Coupons.SingleOrDefaultAsync(c =>
            c.Code == code && (c.AssignedToUserId == null || c.AssignedToUserId == userId));

    /// <summary>Applies one coupon. The total can reach zero, never go below it.</summary>
    public static decimal Apply(decimal subtotal, Coupon coupon)
    {
        var percent = Math.Clamp(coupon.PercentOff, 0, 100);
        return Math.Round(subtotal * (100 - percent) / 100m, 2, MidpointRounding.AwayFromZero);
    }

    public static IResult AlreadyUsed() =>
        Results.Problem("This coupon has already been used.", statusCode: StatusCodes.Status409Conflict);
}

public static class CouponEndpoints
{
    public static void MapVulnerableCoupons(this RouteGroupBuilder group)
    {
        // VULNERABLE (ch07): an oracle for coupon codes. No rate limit, no owner check, and the codes are
        // "VIP-" plus four digits, so 10,000 requests try every personal coupon in the shop.
        group.MapGet("/coupons/{code}", async (string code, AppDbContext db) =>
        {
            var coupon = await db.Coupons.SingleOrDefaultAsync(c => c.Code == code);
            return coupon is null ? Results.NotFound() : Results.Ok(new CouponDto(coupon.Code, coupon.PercentOff));
        });

        // VULNERABLE (ch07): every line is "correct", the design is not.
        // - Coupons stack: ten WELCOME10 add up to 100% off.
        // - "Once per customer" lives in the marketing email, not in the code: nothing records a redemption.
        // - Personal coupons are not checked against the customer they were sent to.
        // - No rate limit: a script can place orders (and burn stock or coupons) as fast as the server answers.
        group.MapPost("/checkout", async (VulnerableCouponCheckoutRequest request, AppDbContext db, HttpContext http) =>
        {
            if (CheckoutEndpoints.Validate(request.Items, request.ShippingAddress) is { } error)
                return Results.ValidationProblem(error);

            var subtotal = await CheckoutEndpoints.SubtotalAsync(request.Items, db);
            if (subtotal is null) return Results.ValidationProblem(new Dictionary<string, string[]>
            {
                ["items"] = ["One or more products do not exist."],
            });

            var percentOff = 0;
            foreach (var code in request.CouponCodes ?? [])
            {
                var coupon = await db.Coupons.SingleOrDefaultAsync(c => c.Code == code);
                if (coupon is not null) percentOff += coupon.PercentOff;
            }

            var order = new Order
            {
                OwnerId = http.User.UserId(),
                Total = subtotal.Value * (100 - percentOff) / 100m,
                ShippingAddress = request.ShippingAddress,
                CreatedAt = DateTimeOffset.UtcNow,
            };
            db.Orders.Add(order);
            await db.SaveChangesAsync();
            return Results.Ok(new CheckoutResult(order.Id, order.Total));
        });
    }

    public static void MapCoupons(this RouteGroupBuilder group)
    {
        // FIX (ch07): the same question, answered only about coupons this customer may use,
        // and at most a few times a minute per customer (threat T19).
        group.MapGet("/coupons/{code}", async (string code, AppDbContext db, HttpContext http) =>
        {
            var coupon = await CouponRules.FindUsableAsync(db, code, http.User.UserId());
            return coupon is null ? Results.NotFound() : Results.Ok(new CouponDto(coupon.Code, coupon.PercentOff));
        })
        .RequireRateLimiting(RateLimits.CouponCheck);
    }
}
