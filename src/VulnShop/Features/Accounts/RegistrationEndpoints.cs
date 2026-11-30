using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using VulnShop.Data;

namespace VulnShop.Features.Accounts;

public sealed record RegisterRequest(string UserName, string Email, string Password);

public static class RegistrationEndpoints
{
    // VULNERABLE (ch05): one unsalted SHA-256 per password, the format VulnShop imported from the old shop.
    // SHA-256 is fast by design, and without a salt the same password always gives the same hash,
    // so a leaked table is cracked with a word list and a few lines of script.
    public static void MapVulnerableRegistration(this RouteGroupBuilder group) =>
        group.MapPost("/register", (RegisterRequest request, AppDbContext db) =>
            Register(request, db, _ => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(request.Password)))))
            .AllowAnonymous();

    // FIX (ch05): the framework's password hasher: a random salt per password and a slow key derivation function.
    public static void MapRegistration(this RouteGroupBuilder group) =>
        group.MapPost("/register", (RegisterRequest request, AppDbContext db, IPasswordHasher<User> hasher) =>
            Register(request, db, user => hasher.HashPassword(user, request.Password)))
            .AllowAnonymous();

    private static async Task<IResult> Register(RegisterRequest request, AppDbContext db, Func<User, string> hash)
    {
        if (string.IsNullOrWhiteSpace(request.UserName) || string.IsNullOrEmpty(request.Password))
            return Results.BadRequest();
        if (await db.Users.AnyAsync(u => u.UserName == request.UserName))
            return Results.Conflict();

        var user = new User { UserName = request.UserName, Email = request.Email, Role = "Customer", PasswordHash = "" };
        user.PasswordHash = hash(user);
        db.Users.Add(user);
        await db.SaveChangesAsync();
        return Results.Created($"/api/users/{user.Id}", new { user.Id, user.UserName });
    }
}
