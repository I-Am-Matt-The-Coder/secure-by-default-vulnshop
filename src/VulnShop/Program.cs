using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.AI;
using VulnShop.Auth;
using VulnShop.Data;
using VulnShop.Features.Accounts;
using VulnShop.Features.Addresses;
using VulnShop.Features.Admin;
using VulnShop.Features.Assistant;
using VulnShop.Features.Cart;
using VulnShop.Features.Checkout;
using VulnShop.Features.Coupons;
using VulnShop.Features.Orders;
using VulnShop.Features.Payments;
using VulnShop.Features.Products;
using VulnShop.Features.Receipts;
using VulnShop.Features.Reviews;
using VulnShop.Security;

var builder = WebApplication.CreateBuilder(args);

// Chapter 3: one flag switches between the misconfigured and the hardened setup.
var hardened = builder.Configuration.IsHardeningEnabled();
if (hardened) builder.AddHardenedDefaults(); else builder.AddMisconfiguredDefaults();

// FIX (ch05): outside Development, refuse to start with a missing, short or published JWT signing key.
if (hardened) builder.Services.AddSigningKeyValidation(builder.Configuration);

// FIX (ch05): salted, slow password hashes; legacy SHA-256 hashes are upgraded at the next login.
builder.Services.AddSingleton<IPasswordHasher<User>, LegacyAwarePasswordHasher>();

// FIX (ch05): one application name and, when configured, a shared key ring that survives restarts and deploys.
var dataProtection = builder.Services.AddDataProtection().SetApplicationName("VulnShop");
if (builder.Configuration["DataProtection:KeysPath"] is { Length: > 0 } keysPath)
    dataProtection.PersistKeysToFileSystem(new DirectoryInfo(keysPath));

// FIX (ch10): named security events (logs + a counter), redaction of personal data and secrets, JSON logs outside Development.
builder.AddSecurityLogging();

// Chapter 6: the reviews page is a Razor component rendered from a minimal API endpoint.
builder.Services.AddRazorComponents();

builder.Services.AddDbContext<AppDbContext>(o =>
    o.UseSqlite(builder.Configuration.GetConnectionString("VulnShop") ?? "Data Source=vulnshop.db"));

var authentication = builder.Services
    .AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(o =>
    {
        o.MapInboundClaims = false; // keep "sub", "name" and "role" as they are in the token
        // FIX (ch08): algorithm, issuer, audience, lifetime and a short clock skew, all stated explicitly.
        o.TokenValidationParameters = JwtValidation.Strict(builder.Configuration);
    });
// VULNERABLE (ch08): a second bearer scheme that validates nothing, used only by /vulnerable/ch08.
authentication.AddNaiveJwtScheme();

// Chapter 8: the lockout clock. Tests can replace it.
builder.Services.AddSingleton(TimeProvider.System);

builder.Services.AddAuthorizationBuilder()
    // FIX (ch02): deny by default. Every endpoint needs an authenticated user unless it opts out with AllowAnonymous().
    .SetFallbackPolicy(new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build())
    .AddPolicy(Policies.AdminOnly, p => p.RequireRole("Admin"))
    .AddPolicy(Policies.OrderOwner, p => p.AddRequirements(new OrderOwnerRequirement()));
builder.Services.AddSingleton<IAuthorizationHandler, OrderOwnerHandler>();

// FIX (ch07): per-user rate limits for the endpoints a script would love to call in a loop.
builder.Services.AddVulnShopRateLimits(builder.Configuration);

// Chapter 11: the external systems checkout and cancellation depend on (simulated), and the invoice renderer.
builder.Services.Configure<FraudOptions>(builder.Configuration.GetSection(FraudOptions.Section));
builder.Services.Configure<InvoiceOptions>(builder.Configuration.GetSection(InvoiceOptions.Section));
builder.Services.AddSingleton<IFraudScreening, SimulatedFraudProvider>();
builder.Services.AddScoped<IWarehouse, SimulatedWarehouse>();
builder.Services.AddSingleton<IInvoiceRenderer, TemplateInvoiceRenderer>();
builder.Services.AddKeyedSingleton<InvoiceRenderSlots>(InvoiceRenderSlots.Vulnerable);
builder.Services.AddKeyedSingleton<InvoiceRenderSlots>(InvoiceRenderSlots.Fixed);

builder.Services.Configure<OutboundUrlOptions>(builder.Configuration.GetSection("OutboundUrls"));
builder.Services.AddHttpClient(ImageImportEndpoints.NaiveClient);
builder.Services.AddHttpClient(ImageImportEndpoints.HardenedClient, c => c.Timeout = TimeSpan.FromSeconds(10))
    .ConfigurePrimaryHttpMessageHandler(OutboundUrlPolicy.CreateHardenedHandler);

// Chapter 12: the shopping assistant. ScriptedShopModel is an offline stand-in for a real model
// (see its comments); to try a real one, register its IChatClient here instead.
builder.Services.Configure<AssistantOptions>(builder.Configuration.GetSection(AssistantOptions.Section));
builder.Services.AddSingleton<ScriptedShopModel>();
// VULNERABLE (ch12): function invocation with the library defaults.
builder.Services.AddKeyedChatClient(AssistantEndpoints.VulnerableClient, sp => sp.GetRequiredService<ScriptedShopModel>())
    .UseFunctionInvocation();
// FIX (ch12): a short leash. A question needs at most a couple of tool rounds; an injected loop gets cut off.
builder.Services.AddKeyedChatClient(AssistantEndpoints.FixedClient, sp => sp.GetRequiredService<ScriptedShopModel>())
    .UseFunctionInvocation(configure: f =>
    {
        f.MaximumIterationsPerRequest = 3;
        f.MaximumConsecutiveErrorsPerRequest = 1;
        f.IncludeDetailedErrors = false; // exception messages stay out of the model's context
    });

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
// After authentication, so the limiter can partition by user.
app.UseRateLimiter();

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

var vulnerableCh05 = app.MapGroup("/vulnerable/ch05").RequireAuthorization();
vulnerableCh05.MapVulnerableRegistration();
vulnerableCh05.MapVulnerableReceipts();

var vulnerableCh06 = app.MapGroup("/vulnerable/ch06").RequireAuthorization();
vulnerableCh06.MapVulnerableSearch();
vulnerableCh06.MapVulnerableReviewPage();
vulnerableCh06.MapVulnerableExport();

var vulnerableCh07 = app.MapGroup("/vulnerable/ch07").RequireAuthorization();
vulnerableCh07.MapVulnerableCoupons();

var vulnerableCh08 = app.MapGroup("/vulnerable/ch08").RequireNaiveJwt();
vulnerableCh08.MapVulnerableLogin();
vulnerableCh08.MapVulnerableTokenEndpoints();

var vulnerableCh09 = app.MapGroup("/vulnerable/ch09").RequireAuthorization();
vulnerableCh09.MapVulnerableSavedCart();
vulnerableCh09.MapVulnerablePaymentWebhook();

var vulnerableCh10 = app.MapGroup("/vulnerable/ch10").RequireAuthorization();
vulnerableCh10.MapVulnerableLoggingLogin();
vulnerableCh10.MapVulnerableRoleChange();

var vulnerableCh11 = app.MapGroup("/vulnerable/ch11").RequireAuthorization();
vulnerableCh11.MapVulnerableScreenedCheckout();
vulnerableCh11.MapVulnerableCancellation();
vulnerableCh11.MapVulnerableInvoices();

var vulnerableCh12 = app.MapGroup("/vulnerable/ch12").RequireAuthorization();
vulnerableCh12.MapVulnerableAssistant();

var vulnerableCh13 = app.MapGroup("/vulnerable/ch13").RequireAuthorization();
vulnerableCh13.MapVulnerableAddressBook();

// Fixed versions.
var api = app.MapGroup("/api");
api.MapOrderEndpoints();
api.MapAdminEndpoints();
api.MapImageImport();
api.MapCheckout();
api.MapRegistration();
api.MapReceipts();
api.MapSearch();
api.MapReviewSubmission();
api.MapReviewPage();
api.MapExport();
api.MapCoupons();
api.MapMe();
api.MapSavedCart();
api.MapPaymentWebhook();
api.MapRoleChange();
api.MapCancellation();
api.MapInvoices();
api.MapAssistant();
api.MapAddressBook();

app.Run();

public partial class Program;
