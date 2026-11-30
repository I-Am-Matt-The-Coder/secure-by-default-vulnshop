using System.Security.Claims;
using System.Text;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using VulnShop.Data;

namespace VulnShop.Auth;

public sealed record LoginRequest(string UserName, string Password);

public static class TokenEndpoints
{
    public static void MapTokenEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapPost("/auth/token", async (LoginRequest request, AppDbContext db, IConfiguration config, IPasswordHasher<User> hasher) =>
        {
            var user = await db.Users.SingleOrDefaultAsync(u => u.UserName == request.UserName);
            if (user is null) return Results.Unauthorized();

            var result = hasher.VerifyHashedPassword(user, user.PasswordHash, request.Password);
            if (result == PasswordVerificationResult.Failed) return Results.Unauthorized();

            // FIX (ch05): the password was right but the hash is old (legacy SHA-256 or fewer iterations):
            // this is the only moment we know the plain password, so store a modern hash now.
            if (result == PasswordVerificationResult.SuccessRehashNeeded)
            {
                user.PasswordHash = hasher.HashPassword(user, request.Password);
                await db.SaveChangesAsync();
            }

            var descriptor = new SecurityTokenDescriptor
            {
                Issuer = config["Jwt:Issuer"],
                Audience = config["Jwt:Audience"],
                Expires = DateTime.UtcNow.AddMinutes(30),
                Subject = new ClaimsIdentity(
                [
                    new Claim("sub", user.Id.ToString()),
                    new Claim("name", user.UserName),
                    new Claim("role", user.Role),
                ]),
                SigningCredentials = new SigningCredentials(SigningKey(config), SecurityAlgorithms.HmacSha256),
            };

            return Results.Ok(new { access_token = new JsonWebTokenHandler().CreateToken(descriptor) });
        }).AllowAnonymous();
    }

    // The key comes from configuration: user secrets in Development, an environment variable or Key Vault
    // in production (chapter 5). JwtSigningKeyValidator refuses missing, short or published keys at startup.
    public static SymmetricSecurityKey SigningKey(IConfiguration config) =>
        new(Encoding.UTF8.GetBytes(config["Jwt:SigningKey"]
            ?? throw new InvalidOperationException("Jwt:SigningKey is not configured.")));

    public static int UserId(this ClaimsPrincipal user) =>
        int.Parse(user.FindFirstValue("sub") ?? throw new InvalidOperationException("No 'sub' claim."));
}
