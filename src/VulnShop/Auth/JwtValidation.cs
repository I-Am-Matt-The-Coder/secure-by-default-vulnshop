using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using VulnShop.Data;
using VulnShop.Security;
using Microsoft.EntityFrameworkCore;

namespace VulnShop.Auth;

public static class JwtValidation
{
    /// <summary>The second bearer scheme, used only by the /vulnerable/ch08 routes.</summary>
    public const string NaiveScheme = "NaiveJwt";

    // FIX (ch08): every check stated, nothing left to luck. One algorithm, one issuer, one audience,
    // a lifetime, and 30 seconds of clock skew instead of the default 5 minutes.
    public static TokenValidationParameters Strict(IConfiguration config) => new()
    {
        ValidIssuer = config["Jwt:Issuer"],
        ValidAudience = config["Jwt:Audience"],
        IssuerSigningKey = TokenEndpoints.SigningKey(config),
        ValidAlgorithms = [SecurityAlgorithms.HmacSha256],
        ValidateIssuer = true,
        ValidateAudience = true,
        ValidateLifetime = true,
        RequireExpirationTime = true,
        RequireSignedTokens = true,
        ClockSkew = TimeSpan.FromSeconds(30),
        NameClaimType = "name",
        RoleClaimType = "role",
    };

    // VULNERABLE (ch08): the configuration that makes "IDX10500: Signature validation failed" go away.
    // Every line was pasted to fix an error on a Friday afternoon, and together they accept any token at all:
    // unsigned ("alg": "none"), signed with any key, expired, or issued for another API.
    // Appendix B: CA5404 flags exactly these lines. The suppression is local, names the reason, and is easy to find.
#pragma warning disable CA5404 // VULNERABLE (ch08) on purpose: the attack in section 8.4 needs this configuration.
    public static TokenValidationParameters Naive() => new()
    {
        ValidateIssuer = false,
        ValidateAudience = false,
        ValidateLifetime = false,
        RequireSignedTokens = false,
        SignatureValidator = (token, _) => new JsonWebToken(token),
        NameClaimType = "name",
        RoleClaimType = "role",
    };
#pragma warning restore CA5404

    public static void AddNaiveJwtScheme(this Microsoft.AspNetCore.Authentication.AuthenticationBuilder builder) =>
        builder.AddJwtBearer(NaiveScheme, o =>
        {
            o.MapInboundClaims = false;
            o.TokenValidationParameters = Naive();
        });

    // Who am I, according to the token? Same handler on both routes, only the scheme differs.
    private static IResult Me(HttpContext http) => Results.Ok(new
    {
        sub = http.User.FindFirst("sub")?.Value,
        name = http.User.Identity?.Name,
        role = http.User.FindFirst("role")?.Value,
    });

    private static async Task<IResult> ListUsers(AppDbContext db) =>
        Results.Ok(await db.Users.Select(u => new { u.Id, u.UserName, u.Email, u.Role }).ToListAsync());

    // VULNERABLE (ch08): the right policies (authenticated user, AdminOnly) on top of a token nobody validated.
    public static RouteGroupBuilder RequireNaiveJwt(this RouteGroupBuilder group) =>
        group.RequireAuthorization(new AuthorizeAttribute { AuthenticationSchemes = NaiveScheme });

    public static void MapVulnerableTokenEndpoints(this RouteGroupBuilder group)
    {
        group.MapGet("/me", Me);
        group.MapGet("/admin/users", ListUsers).RequireAuthorization(Policies.AdminOnly);
    }

    // FIX (ch08): the same endpoint behind the strictly validated default scheme.
    public static void MapMe(this RouteGroupBuilder group) => group.MapGet("/me", Me);
}
