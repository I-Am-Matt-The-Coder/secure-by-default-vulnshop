using Microsoft.EntityFrameworkCore;
using VulnShop.Auth;
using VulnShop.Data;

namespace VulnShop.Features.Orders;

// Chapter 11: customers can cancel an order that hasn't shipped yet. The refund becomes store credit.

public interface IWarehouse
{
    /// <summary>Stops the parcel. Throws <see cref="ShipmentAlreadyDispatchedException"/> if it has already left.</summary>
    Task CancelShipmentAsync(int orderId, CancellationToken cancellationToken);
}

public sealed class ShipmentAlreadyDispatchedException(int orderId)
    : Exception($"Order {orderId} has already left the warehouse.");

/// <summary>
/// A stand-in for the warehouse system. In VulnShop the warehouse's own record is the order's ShippedAt column;
/// in a real shop it is another system, behind an HTTP call that can also time out.
/// </summary>
public sealed class SimulatedWarehouse(AppDbContext db) : IWarehouse
{
    public async Task CancelShipmentAsync(int orderId, CancellationToken cancellationToken)
    {
        var shippedAt = await db.Orders.Where(o => o.Id == orderId).Select(o => o.ShippedAt).SingleAsync(cancellationToken);
        if (shippedAt is not null) throw new ShipmentAlreadyDispatchedException(orderId);
    }
}

public sealed record CancellationResult(int OrderId, decimal StoreCredit);

public static class CancellationEndpoints
{
    public static void MapVulnerableCancellation(this RouteGroupBuilder group)
    {
        group.MapPost("/orders/{id:int}/cancel", async (int id, AppDbContext db, IWarehouse warehouse, HttpContext http) =>
        {
            var userId = http.User.UserId();
            var order = await db.Orders.SingleOrDefaultAsync(o => o.Id == id && o.OwnerId == userId);
            if (order is null) return Results.NotFound();
            if (order.CancelledAt is not null) return Results.Conflict();

            // VULNERABLE (ch11): three steps, three moments, no transaction. Step 1 is saved before step 2 can fail.
            // 1. Refund first, "so the customer sees the credit straight away".
            var customer = await db.Users.SingleAsync(u => u.Id == userId);
            customer.StoreCredit += order.Total;
            await db.SaveChangesAsync();

            // 2. Stop the parcel. For a shipped order this throws, the request ends with a 500... and step 1 stays.
            await warehouse.CancelShipmentAsync(order.Id, http.RequestAborted);

            // 3. Mark the order as cancelled. Never reached for a shipped order, so the next attempt refunds it again.
            order.CancelledAt = DateTimeOffset.UtcNow;
            await db.SaveChangesAsync();

            return Results.Ok(new CancellationResult(order.Id, customer.StoreCredit));
        });
    }

    public static void MapCancellation(this RouteGroupBuilder group)
    {
        group.MapPost("/orders/{id:int}/cancel", async (int id, AppDbContext db, IWarehouse warehouse,
            HttpContext http, TimeProvider clock) =>
        {
            var userId = http.User.UserId();
            var order = await db.Orders.AsNoTracking().SingleOrDefaultAsync(o => o.Id == id && o.OwnerId == userId);
            if (order is null) return Results.NotFound();

            // FIX (ch11): expected failures are checked up front and answered as results,
            // not discovered as exceptions halfway through the work.
            if (order.CancelledAt is not null) return AlreadyCancelled();
            if (order.ShippedAt is not null) return AlreadyShipped();

            // FIX (ch11): the step we can't roll back (another system) runs first. If it fails, nothing has changed yet.
            try
            {
                await warehouse.CancelShipmentAsync(order.Id, http.RequestAborted);
            }
            catch (ShipmentAlreadyDispatchedException)
            {
                return AlreadyShipped(); // it left between our check and the call
            }

            // FIX (ch11): the cancellation and the refund are one transaction: both happen, or neither does.
            await using var transaction = await db.Database.BeginTransactionAsync(http.RequestAborted);

            // The conditional update makes "cancel" happen once, even for two requests at the same moment
            // (chapter 7's check-then-act). The database decides, not the order we loaded a few lines ago.
            var cancelled = await db.Orders
                .Where(o => o.Id == order.Id && o.CancelledAt == null)
                .ExecuteUpdateAsync(s => s.SetProperty(o => o.CancelledAt, clock.GetUtcNow()), http.RequestAborted);
            if (cancelled == 0) return AlreadyCancelled();

            var customer = await db.Users.SingleAsync(u => u.Id == userId, http.RequestAborted);
            customer.StoreCredit += order.Total;
            await db.SaveChangesAsync(http.RequestAborted);

            await transaction.CommitAsync(http.RequestAborted);
            return Results.Ok(new CancellationResult(order.Id, customer.StoreCredit));
        });

        group.MapGet("/store-credit", async (AppDbContext db, HttpContext http) =>
        {
            var userId = http.User.UserId();
            var credit = await db.Users.Where(u => u.Id == userId).Select(u => u.StoreCredit).SingleAsync();
            return Results.Ok(new { storeCredit = credit });
        });
    }

    private static IResult AlreadyCancelled() =>
        Results.Problem(statusCode: StatusCodes.Status409Conflict, title: "This order is already cancelled.");

    private static IResult AlreadyShipped() =>
        Results.Problem(statusCode: StatusCodes.Status409Conflict,
            title: "This order has already shipped.", detail: "Request a return instead.");
}
