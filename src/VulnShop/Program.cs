using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using VulnShop.Auth;
using VulnShop.Data;
using VulnShop.Features.Admin;
using VulnShop.Features.Checkout;
using VulnShop.Features.Orders;
using VulnShop.Features.Products;
using VulnShop.Security;

var builder = WebApplication.CreateBuilder(args);

// Chapter 3: one flag switches between the misconfigured and the hardened setup.
var hardened = builder.Configuration.IsHardeningEnabled();
if (hardened) builder.AddHardenedDefaults(); else builder.AddMisconfiguredDefaults();

builder.Services.AddDbContext<AppDbContext>(o =>
    o.UseSqlite(builder.Configuration.GetConnectionString("VulnShop") ?? "Data Source=vulnshop.db"));

builder.Services
    .AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(o =>
    {
        o.MapInboundClaims = false; // keep "sub", "name" and "role" as they are in the token
        o.TokenValidationParameters = new TokenValidationParameters
        {
            ValidIssuer = builder.Configuration["Jwt:Issuer"],
            ValidAudience = builder.Configuration["Jwt:Audience"],
            IssuerSigningKey = TokenEndpoints.SigningKey(builder.Configuration),
            NameClaimType = "name",
            RoleClaimType = "role",
        };
    });

builder.Services.AddAuthorizationBuilder()
    // FIX (ch02): deny by default. Every endpoint needs an authenticated user unless it opts out with AllowAnonymous().
    .SetFallbackPolicy(new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build())
    .AddPolicy(Policies.AdminOnly, p => p.RequireRole("Admin"))
    .AddPolicy(Policies.OrderOwner, p => p.AddRequirements(new OrderOwnerRequirement()));
builder.Services.AddSingleton<IAuthorizationHandler, OrderOwnerHandler>();

builder.Services.Configure<OutboundUrlOptions>(builder.Configuration.GetSection("OutboundUrls"));
builder.Services.AddHttpClient(ImageImportEndpoints.NaiveClient);
builder.Services.AddHttpClient(ImageImportEndpoints.HardenedClient, c => c.Timeout = TimeSpan.FromSeconds(10))
    .ConfigurePrimaryHttpMessageHandler(OutboundUrlPolicy.CreateHardenedHandler);

var app = builder.Build();

using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
    db.Database.EnsureCreated();
    AppDbContext.Seed(db);
}

if (hardened) app.UseHardenedPipeline(); else app.UseMisconfiguredPipeline();

app.UseAuthentication();
app.UseAuthorization();

app.MapTokenEndpoints();
app.MapCatalogEndpoints();
if (hardened) app.MapHardenedInfrastructure(); else app.MapMisconfiguredInfrastructure();

// Vulnerable versions, one group per chapter, so every attack in the book can be replayed.
var vulnerableCh01 = app.MapGroup("/vulnerable/ch01").RequireAuthorization();
vulnerableCh01.MapVulnerableCheckout();

var vulnerable = app.MapGroup("/vulnerable/ch02").RequireAuthorization();
vulnerable.MapVulnerableOrderEndpoints();
vulnerable.MapVulnerableAdminEndpoints();
vulnerable.MapVulnerableImageImport();

// Fixed versions.
var api = app.MapGroup("/api");
api.MapOrderEndpoints();
api.MapAdminEndpoints();
api.MapImageImport();
api.MapCheckout();

app.Run();

public partial class Program;
