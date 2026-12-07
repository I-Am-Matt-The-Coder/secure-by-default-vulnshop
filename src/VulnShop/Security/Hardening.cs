using Microsoft.Extensions.Options;
using VulnShop.Features.Admin;

namespace VulnShop.Security;

/// <summary>
/// Chapter 3 settings. "Hardening:Enabled" switches between the misconfigured pipeline
/// (false, to replay the attacks) and the hardened one (true, the default).
/// </summary>
public sealed class HardeningOptions
{
    public const string Section = "Hardening";

    public bool Enabled { get; set; } = true;

    /// <summary>Browser origins allowed to call the API cross-origin (the shop's front end).</summary>
    public string[] AllowedOrigins { get; set; } = [];
}

// FIX (ch03): the configuration is checked when the app starts, so a wrong value
// stops the deployment instead of reaching production silently.
public sealed class HardeningOptionsValidator(IHostEnvironment environment) : IValidateOptions<HardeningOptions>
{
    public ValidateOptionsResult Validate(string? name, HardeningOptions options)
    {
        if (environment.IsDevelopment()) return ValidateOptionsResult.Success;

        var errors = new List<string>();
        if (options.AllowedOrigins.Length == 0)
            errors.Add("Hardening:AllowedOrigins must list the front-end origins.");
        foreach (var origin in options.AllowedOrigins)
        {
            if (origin == "*" || !Uri.TryCreate(origin, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps)
                errors.Add($"'{origin}' is not allowed in Hardening:AllowedOrigins: use explicit https origins.");
        }

        return errors.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(errors);
    }
}

public static class HardeningExtensions
{
    public static bool IsHardeningEnabled(this IConfiguration config) =>
        config.GetValue($"{HardeningOptions.Section}:Enabled", true);

    // ---------------------------------------------------------------- services

    // VULNERABLE (ch03): the "make it work on Friday afternoon" setup.
    public static void AddMisconfiguredDefaults(this WebApplicationBuilder builder)
    {
        builder.Services.AddOpenApi();

        // VULNERABLE (ch03): reflects any Origin and allows credentials. AllowAnyOrigin() + AllowCredentials()
        // is rejected by the CORS service, so this line is how people get around the check.
        builder.Services.AddCors(o => o.AddDefaultPolicy(p => p
            .SetIsOriginAllowed(_ => true)
            .AllowAnyHeader()
            .AllowAnyMethod()
            .AllowCredentials()));
    }

    public static void AddHardenedDefaults(this WebApplicationBuilder builder)
    {
        builder.Services.AddOpenApi();

        // FIX (ch03): validate the security-relevant configuration at startup.
        builder.Services.AddSingleton<IValidateOptions<HardeningOptions>, HardeningOptionsValidator>();
        builder.Services.AddOptions<HardeningOptions>()
            .Bind(builder.Configuration.GetSection(HardeningOptions.Section))
            .ValidateOnStart();

        // FIX (ch03): no exception details in responses outside Development, just a ProblemDetails body.
        builder.Services.AddProblemDetails();
        // FIX (ch11): count every unhandled exception as a security event before the generic 500 is written.
        builder.Services.AddExceptionHandler<ExceptionEvents>();

        // FIX (ch03): an explicit list of origins, no credentials (VulnShop uses bearer tokens, not cookies).
        var origins = builder.Configuration.GetSection($"{HardeningOptions.Section}:AllowedOrigins").Get<string[]>() ?? [];
        builder.Services.AddCors(o => o.AddDefaultPolicy(p => p
            .WithOrigins(origins)
            .WithHeaders("Authorization", "Content-Type")
            .WithMethods("GET", "POST")));

        // FIX (ch03): HSTS for one year, subdomains included.
        builder.Services.AddHsts(o =>
        {
            o.MaxAge = TimeSpan.FromDays(365);
            o.IncludeSubDomains = true;
        });

        // FIX (ch03): do not advertise the web server in every response.
        builder.WebHost.ConfigureKestrel(o => o.AddServerHeader = false);
    }

    // ---------------------------------------------------------------- pipeline

    public static void UseMisconfiguredPipeline(this WebApplication app)
    {
        // VULNERABLE (ch03): the developer exception page in every environment,
        // copied from an old tutorial "so we can see what's going on in staging".
        app.UseDeveloperExceptionPage();
        app.UseCors();
    }

    public static void UseHardenedPipeline(this WebApplication app)
    {
        if (!app.Environment.IsDevelopment())
        {
            // FIX (ch03): WebApplication adds the developer exception page in Development only.
            // Everywhere else, unhandled exceptions become a generic ProblemDetails 500.
            app.UseExceptionHandler();
            app.UseHsts();
        }

        app.UseHttpsRedirection();
        app.UseSecurityHeaders();
        app.UseCors();
    }

    // FIX (ch03): headers are added in OnStarting, so they are also present on error responses
    // (the exception handler clears the headers that were set before the exception).
    public static void UseSecurityHeaders(this IApplicationBuilder app) =>
        app.Use(async (context, next) =>
        {
            context.Response.OnStarting(() =>
            {
                var headers = context.Response.Headers;
                headers["X-Content-Type-Options"] = "nosniff";
                headers["Referrer-Policy"] = "no-referrer";
                headers["X-Frame-Options"] = "DENY";
                // An API returns JSON, never pages: nothing may load, nothing may frame it.
                headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'";
                return Task.CompletedTask;
            });
            await next();
        });

    // ---------------------------------------------------------------- endpoints

    public static void MapMisconfiguredInfrastructure(this WebApplication app)
    {
        // VULNERABLE (ch03): the OpenAPI document is published in production, anonymously,
        // "so the front-end team can generate the client". It is a map of every route, internal ones included.
        app.MapOpenApi().AllowAnonymous();
        app.MapInternalEndpoints();
    }

    public static void MapHardenedInfrastructure(this WebApplication app)
    {
        // FIX (ch03): developer tooling exists only in Development.
        if (app.Environment.IsDevelopment())
        {
            app.MapOpenApi().AllowAnonymous();
            app.MapInternalEndpoints();
        }
    }
}
