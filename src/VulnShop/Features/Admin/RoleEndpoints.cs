using System.Diagnostics;
using Microsoft.EntityFrameworkCore;
using VulnShop.Auth;
using VulnShop.Data;
using VulnShop.Security;

namespace VulnShop.Features.Admin;

public sealed record ChangeRoleRequest(string Role);

/// <summary>Chapter 10: admins promote and demote users. The most privileged action in the shop.</summary>
public static class RoleEndpoints
{
    private static readonly string[] Roles = ["Customer", "Admin"];

    // VULNERABLE (ch10): correctly authorized (chapter 2), and completely silent.
    // Nothing records who promoted whom, or when. When a customer turns out to be an admin,
    // nobody can say how it happened, and the admin who did it can deny it (repudiation).
    public static void MapVulnerableRoleChange(this RouteGroupBuilder group) =>
        group.MapPost("/admin/users/{id:int}/role", async (int id, ChangeRoleRequest request, AppDbContext db) =>
        {
            var user = await db.Users.FindAsync(id);
            if (user is null) return Results.NotFound();

            user.Role = request.Role;
            await db.SaveChangesAsync();
            return Results.NoContent();
        }).RequireAuthorization(Policies.AdminOnly);

    public static void MapRoleChange(this RouteGroupBuilder group)
    {
        // FIX (ch10): the change and its audit record are saved together, in one transaction.
        // Either both exist or neither does: there is no "changed, but the audit write failed".
        group.MapPost("/admin/users/{id:int}/role", async (int id, ChangeRoleRequest request, AppDbContext db,
            HttpContext http, SecurityEvents events, TimeProvider clock) =>
        {
            if (!Roles.Contains(request.Role))
                return Results.Problem("Unknown role.", statusCode: StatusCodes.Status400BadRequest);

            var user = await db.Users.FindAsync(id);
            if (user is null) return Results.NotFound();

            var actorId = http.User.UserId();
            var oldRole = user.Role;
            user.Role = request.Role;
            db.AuditEvents.Add(new AuditEvent
            {
                OccurredAt = clock.GetUtcNow(),
                ActorId = actorId,
                Action = "user.role_changed",
                Target = $"user:{id}",
                Details = $"{oldRole} -> {request.Role}",
                TraceId = Activity.Current?.TraceId.ToString() ?? http.TraceIdentifier,
            });
            await db.SaveChangesAsync();

            events.RoleChanged(actorId, id, oldRole, request.Role);
            return Results.NoContent();
        }).RequireAuthorization(Policies.AdminOnly);

        // FIX (ch10): admins can read the trail. Nobody can edit it through the API.
        group.MapGet("/admin/audit", async (string? target, AppDbContext db) =>
        {
            var query = db.AuditEvents.AsQueryable();
            if (!string.IsNullOrEmpty(target)) query = query.Where(e => e.Target == target);
            return Results.Ok(await query.OrderByDescending(e => e.Id).Take(100).ToListAsync());
        }).RequireAuthorization(Policies.AdminOnly);
    }
}
