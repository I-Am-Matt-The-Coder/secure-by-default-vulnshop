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
            IPasswordHasher<User> hasher, TimeProvider time, SecurityEvents events) =>
        {
            var now = time.GetUtcNow();
            var user = await db.Users.SingleOrDefaultAsync(u => u.UserName == request.UserName);

            // FIX (ch08): an unknown user costs the same password hash as a known one,
            // so the response time does not reveal which user names exist.
            if (user is null)
            {
                hasher.VerifyHashedPassword(LoginProtection.DummyUser, LoginProtection.DummyHash, request.Password);
                // FIX (ch10): the reason goes to the log, never to the caller. The user name is classified
                // as personal data, so it is pseudonymized before it reaches any log sink.
                events.LoginFailed(request.UserName, "unknown user");
                return LoginProtection.Rejected();
            }

            // FIX (ch08): a locked account is not even checked, and the answer is the same 401 as a wrong password.
            if (user.LockoutEnd is { } lockoutEnd && lockoutEnd > now)
            {
                events.LoginFailed(user.UserName, "locked out");
                return LoginProtection.Rejected();
            }

            var result = hasher.VerifyHashedPassword(user, user.PasswordHash, request.Password);
            if (result == PasswordVerificationResult.Failed)
            {
                LoginProtection.RecordFailure(user, now);
                await db.SaveChangesAsync();
                events.LoginFailed(user.UserName, "wrong password");
                if (user.LockoutEnd is { } until && until > now) events.AccountLockedOut(user.UserName, until);
                return LoginProtection.Rejected();
            }

            LoginProtection.RecordSuccess(user);

            // FIX (ch05): the password was right but the hash is old (legacy SHA-256 or fewer iterations):
            // this is the only moment we know the plain password, so store a modern hash now.
            if (result == PasswordVerificationResult.SuccessRehashNeeded)
                user.PasswordHash = hasher.HashPassword(user, request.Password);

            await db.SaveChangesAsync();
            events.LoginSucceeded(user.Id); // FIX (ch10): the user id, never the token.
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

    // VULNERABLE (ch10): the same login, with the logging a tired developer adds to debug a support ticket.
    // - The whole request is logged. LoginRequest is a record, and a record's ToString() prints every property,
    //   so the password lands in the log in plain text.
    // - The issued token is logged too: anyone who can read the logs can be anyone who logged in.
    // - The user name is interpolated into the message, so a name with a line break forges a log line.
    public static void MapVulnerableLoggingLogin(this RouteGroupBuilder group) =>
        group.MapPost("/auth/token", async (LoginRequest request, AppDbContext db, IConfiguration config,
            IPasswordHasher<User> hasher, ILoggerFactory loggers) =>
        {
            var log = loggers.CreateLogger("VulnShop.Auth");
#pragma warning disable CA2254 // VULNERABLE (ch10) on purpose: the template is built from user input.
            log.LogInformation($"Login attempt: {request}");

            var user = await db.Users.SingleOrDefaultAsync(u => u.UserName == request.UserName);
            if (user is null || hasher.VerifyHashedPassword(user, user.PasswordHash, request.Password) == PasswordVerificationResult.Failed)
            {
                log.LogWarning($"Login failed for {request.UserName}");
                return Results.Unauthorized();
            }

            var token = IssueToken(user, config, TimeSpan.FromMinutes(30));
            log.LogInformation($"Login succeeded for {user.UserName} <{user.Email}>, token {token}");
#pragma warning restore CA2254
            return Results.Ok(new { access_token = token });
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
