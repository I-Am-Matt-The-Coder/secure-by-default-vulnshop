using Microsoft.EntityFrameworkCore;
using VulnShop.Data;
using VulnShop.Security;

namespace VulnShop.Features.Admin;

public static class AdminEndpoints
{
    private static async Task<IResult> ListUsers(AppDbContext db) =>
        Results.Ok(await db.Users.Select(u => new { u.Id, u.UserName, u.Email, u.Role }).ToListAsync());

    // VULNERABLE (ch02): "the admin menu is hidden in the UI" is not access control.
    // The endpoint only requires a logged-in user, so any customer can call it directly.
    public static void MapVulnerableAdminEndpoints(this RouteGroupBuilder group) =>
        group.MapGet("/admin/users", ListUsers);

    // FIX (ch02): function-level authorization, enforced on the server.
    public static void MapAdminEndpoints(this RouteGroupBuilder group) =>
        group.MapGet("/admin/users", ListUsers).RequireAuthorization(Policies.AdminOnly);
}

public static class InternalEndpoints
{
    // VULNERABLE (ch02): a classic "internal only" endpoint that trusts the caller's IP address.
    // From outside it returns 404, but any SSRF in the app turns the server itself into the caller.
    public static void MapInternalEndpoints(this IEndpointRouteBuilder app) =>
        app.MapGet("/internal/diagnostics", (HttpContext http, IConfiguration config) =>
        {
            var remote = http.Connection.RemoteIpAddress;
            if (remote is null || !System.Net.IPAddress.IsLoopback(remote)) return Results.NotFound();

            return Results.Ok(new
            {
                environment = config["ASPNETCORE_ENVIRONMENT"],
                jwtSigningKey = config["Jwt:SigningKey"], // exactly the kind of secret that leaks this way
            });
        }).AllowAnonymous();
}
