using System.Security.Claims;
using System.Text;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using VulnShop.Data;
using VulnShop.Security;

namespace VulnShop.Auth;

public sealed record LoginRequest(string UserName, string Password);

public static class TokenEndpoints
{
    public static void MapTokenEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapPost("/auth/token", async (LoginRequest request, AppDbContext db, IConfiguration config,
            IPasswordHasher<User> hasher, TimeProvider time) =>
        {
            var now = time.GetUtcNow();
            var user = await db.Users.SingleOrDefaultAsync(u => u.UserName == request.UserName);

            // FIX (ch08): an unknown user costs the same password hash as a known one,
            // so the response time does not reveal which user names exist.
            if (user is null)
            {
                hasher.VerifyHashedPassword(LoginProtection.DummyUser, LoginProtection.DummyHash, request.Password);
                return LoginProtection.Rejected();
            }

            // FIX (ch08): a locked account is not even checked, and the answer is the same 401 as a wrong password.
            if (user.LockoutEnd is { } lockoutEnd && lockoutEnd > now) return LoginProtection.Rejected();

            var result = hasher.VerifyHashedPassword(user, user.PasswordHash, request.Password);
            if (result == PasswordVerificationResult.Failed)
            {
                LoginProtection.RecordFailure(user, now);
                await db.SaveChangesAsync();
                return LoginProtection.Rejected();
            }

            LoginProtection.RecordSuccess(user);

            // FIX (ch05): the password was right but the hash is old (legacy SHA-256 or fewer iterations):
            // this is the only moment we know the plain password, so store a modern hash now.
            if (result == PasswordVerificationResult.SuccessRehashNeeded)
                user.PasswordHash = hasher.HashPassword(user, request.Password);

            await db.SaveChangesAsync();
            return Results.Ok(new { access_token = IssueToken(user, config, TimeSpan.FromMinutes(30)) });
        })
        .AllowAnonymous()
        .RequireRateLimiting(RateLimits.Login); // FIX (ch08): a cap per client address, on top of the lockout per account.
    }

    // VULNERABLE (ch08): the login endpoint as many projects first write it.
    // - "No such user" and "wrong password" are different answers (user enumeration).
    // - Unknown users return at once, wrong passwords after a slow hash (enumeration by timing).
    // - No lockout and no rate limit: a script can try passwords until the morning.
    // - The token lives for a week, so a stolen one stays useful for a week.
    public static void MapVulnerableLogin(this RouteGroupBuilder group) =>
        group.MapPost("/auth/token", async (LoginRequest request, AppDbContext db, IConfiguration config, IPasswordHasher<User> hasher) =>
        {
            var user = await db.Users.SingleOrDefaultAsync(u => u.UserName == request.UserName);
            if (user is null) return Results.NotFound(new { error = $"No user called '{request.UserName}'." });

            if (hasher.VerifyHashedPassword(user, user.PasswordHash, request.Password) == PasswordVerificationResult.Failed)
                return Results.Json(new { error = "Wrong password." }, statusCode: StatusCodes.Status401Unauthorized);

            return Results.Ok(new { access_token = IssueToken(user, config, TimeSpan.FromDays(7)) });
        }).AllowAnonymous();

    public static string IssueToken(User user, IConfiguration config, TimeSpan lifetime)
    {
        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = config["Jwt:Issuer"],
            Audience = config["Jwt:Audience"],
            Expires = DateTime.UtcNow.Add(lifetime),
            Subject = new ClaimsIdentity(
            [
                new Claim("sub", user.Id.ToString()),
                new Claim("name", user.UserName),
                new Claim("role", user.Role),
            ]),
            SigningCredentials = new SigningCredentials(SigningKey(config), SecurityAlgorithms.HmacSha256),
        };
        return new JsonWebTokenHandler().CreateToken(descriptor);
    }

    // The key comes from configuration: user secrets in Development, an environment variable or Key Vault
    // in production (chapter 5). JwtSigningKeyValidator refuses missing, short or published keys at startup.
    public static SymmetricSecurityKey SigningKey(IConfiguration config) =>
        new(Encoding.UTF8.GetBytes(config["Jwt:SigningKey"]
            ?? throw new InvalidOperationException("Jwt:SigningKey is not configured.")));

    public static int UserId(this ClaimsPrincipal user) =>
        int.Parse(user.FindFirstValue("sub") ?? throw new InvalidOperationException("No 'sub' claim."));
}
