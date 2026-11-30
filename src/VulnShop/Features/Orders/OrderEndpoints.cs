using Microsoft.AspNetCore.Authorization;
using Microsoft.EntityFrameworkCore;
using VulnShop.Auth;
using VulnShop.Data;
using VulnShop.Security;

namespace VulnShop.Features.Orders;

public sealed record OrderDto(int Id, int OwnerId, decimal Total, string ShippingAddress, DateTimeOffset CreatedAt)
{
    public static OrderDto From(Order o) => new(o.Id, o.OwnerId, o.Total, o.ShippingAddress, o.CreatedAt);
}

public static class OrderEndpoints
{
    public static void MapVulnerableOrderEndpoints(this RouteGroupBuilder group)
    {
        // VULNERABLE (ch02): the caller is authenticated, but nobody checks that the order is theirs.
        // Any logged-in customer can walk the ids (1, 2, 3, ...) and read every customer's address. This is IDOR.
        group.MapGet("/orders/{id:int}", async (int id, AppDbContext db) =>
        {
            var order = await db.Orders.FindAsync(id);
            return order is null ? Results.NotFound() : Results.Ok(OrderDto.From(order));
        });

        // VULNERABLE (ch02): the filter comes from the query string, so ?ownerId=2 lists someone else's orders.
        group.MapGet("/orders", async (int ownerId, AppDbContext db) =>
            Results.Ok(await db.Orders.Where(o => o.OwnerId == ownerId).Select(o => OrderDto.From(o)).ToListAsync()));
    }

    public static void MapOrderEndpoints(this RouteGroupBuilder group)
    {
        // FIX (ch02): load the resource, then ask the authorization service about *this* resource.
        group.MapGet("/orders/{id:int}", async (int id, AppDbContext db, HttpContext http, IAuthorizationService authz) =>
        {
            var order = await db.Orders.FindAsync(id);
            if (order is null) return Results.NotFound();

            var result = await authz.AuthorizeAsync(http.User, order, Policies.OrderOwner);
            // 404 rather than 403: do not confirm to an attacker that order 3 exists.
            return result.Succeeded ? Results.Ok(OrderDto.From(order)) : Results.NotFound();
        });

        // FIX (ch02): the owner comes from the token, never from the request.
        group.MapGet("/orders", async (HttpContext http, AppDbContext db) =>
        {
            var userId = http.User.UserId();
            return Results.Ok(await db.Orders.Where(o => o.OwnerId == userId).Select(o => OrderDto.From(o)).ToListAsync());
        });
    }
}
