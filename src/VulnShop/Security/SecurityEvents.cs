using System.Diagnostics.Metrics;
using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.Extensions.Compliance.Classification;
using Microsoft.Extensions.Compliance.Redaction;

namespace VulnShop.Security;

/// <summary>
/// FIX (ch10): VulnShop's data classes. Every log parameter that carries personal data or a secret
/// says so with an attribute, and the redaction configured in <see cref="SecurityLoggingExtensions"/>
/// decides what reaches the log sinks.
/// </summary>
public static class VulnShopTaxonomy
{
    public const string Name = "VulnShop";

    /// <summary>User names, emails, addresses: pseudonymized with an HMAC, so the same user gives the same value.</summary>
    public static DataClassification Personal => new(Name, nameof(Personal));

    /// <summary>Passwords, tokens, keys: erased. There is no good reason to see them in a log, ever.</summary>
    public static DataClassification Secret => new(Name, nameof(Secret));
}

public sealed class PersonalDataAttribute() : DataClassificationAttribute(VulnShopTaxonomy.Personal);

public sealed class SecretDataAttribute() : DataClassificationAttribute(VulnShopTaxonomy.Secret);

/// <summary>
/// FIX (ch10): one class that names every security event VulnShop emits. Each event is a structured log entry
/// with a stable event id (what you search and alert on) and one increment of a counter (what you graph and alert on).
/// Event ids are a contract with whoever writes the alert rules: never reuse or renumber them.
/// </summary>
public sealed partial class SecurityEvents
{
    public const string MeterName = "VulnShop.Security";
    public const string CounterName = "vulnshop.security.events";

    private readonly ILogger<SecurityEvents> _logger;
    private readonly Counter<long> _events;

    public SecurityEvents(ILogger<SecurityEvents> logger, IMeterFactory meters)
    {
        _logger = logger;
        _events = meters.Create(MeterName)
            .CreateCounter<long>(CounterName, unit: "{event}", description: "Security events, tagged with event.name.");
    }

    /// <summary>FIX (ch12): the assistant's answer contained images or links that the output policy removed.</summary>
    public void AssistantOutputBlocked(int userId, int removed)
    {
        LogAssistantOutputBlocked(userId, removed);
        Count("assistant.output_blocked");
    }

    public void LoginSucceeded(int userId)
    {
        LogLoginSucceeded(userId);
        Count("login.succeeded");
    }

    /// <param name="reason">For the log only. The caller still gets the same 401 for every reason (chapter 8).</param>
    public void LoginFailed(string userName, string reason)
    {
        LogLoginFailed(userName, reason);
        Count("login.failed");
    }

    public void AccountLockedOut(string userName, DateTimeOffset until)
    {
        LogAccountLockedOut(userName, until);
        Count("account.locked_out");
    }

    public void AccessDenied(string? userId, string method, string path)
    {
        LogAccessDenied(userId ?? "anonymous", method, path);
        Count("access.denied");
    }

    public void OutboundUrlBlocked(string? host, string reason)
    {
        LogOutboundUrlBlocked(host ?? "(unparsable)", reason);
        Count("outbound_url.blocked");
    }

    public void WebhookSignatureRejected(string source)
    {
        LogWebhookSignatureRejected(source);
        Count("webhook.signature_rejected");
    }

    public void WebhookSecretMissing(string source)
    {
        LogWebhookSecretMissing(source);
        Count("webhook.secret_missing");
    }

    public void WebhookEventMismatch(string eventId, int orderId)
    {
        LogWebhookEventMismatch(eventId, orderId);
        Count("webhook.event_mismatch");
    }

    public void RateLimited(string policy, string? userId, string path)
    {
        LogRateLimited(policy, userId ?? "anonymous", path);
        Count("rate_limit.rejected");
    }

    public void RoleChanged(int actorId, int userId, string oldRole, string newRole)
    {
        LogRoleChanged(actorId, userId, oldRole, newRole);
        Count("user.role_changed");
    }

    public void FraudScreeningUnavailable(string reason)
    {
        LogFraudScreeningUnavailable(reason);
        Count("fraud_screening.unavailable");
    }

    public void UnhandledException(string exceptionType, string method, string path)
    {
        LogUnhandledException(exceptionType, method, path);
        Count("error.unhandled");
    }

    private void Count(string eventName) =>
        _events.Add(1, new KeyValuePair<string, object?>("event.name", eventName));

    // Message templates are constants. User input travels as a parameter, never as part of the template (CA2254).
    [LoggerMessage(EventId = 1801, EventName = "AssistantOutputBlocked", Level = LogLevel.Warning,
        Message = "Removed {Removed} images or links from the assistant's answer to user {UserId}")]
    private partial void LogAssistantOutputBlocked(int userId, int removed);

    [LoggerMessage(EventId = 1000, EventName = "LoginSucceeded", Level = LogLevel.Information,
        Message = "Login succeeded for user {UserId}")]
    private partial void LogLoginSucceeded(int userId);

    [LoggerMessage(EventId = 1001, EventName = "LoginFailed", Level = LogLevel.Warning,
        Message = "Login failed for {UserName}: {Reason}")]
    private partial void LogLoginFailed([PersonalData] string userName, string reason);

    [LoggerMessage(EventId = 1002, EventName = "AccountLockedOut", Level = LogLevel.Warning,
        Message = "Account {UserName} locked out until {LockoutEnd}")]
    private partial void LogAccountLockedOut([PersonalData] string userName, DateTimeOffset lockoutEnd);

    [LoggerMessage(EventId = 1101, EventName = "AccessDenied", Level = LogLevel.Warning,
        Message = "Access denied for user {UserId} on {Method} {Path}")]
    private partial void LogAccessDenied(string userId, string method, string path);

    [LoggerMessage(EventId = 1201, EventName = "OutboundUrlBlocked", Level = LogLevel.Warning,
        Message = "Blocked outbound request to host {Host}: {Reason}")]
    private partial void LogOutboundUrlBlocked(string host, string reason);

    [LoggerMessage(EventId = 1301, EventName = "WebhookSignatureRejected", Level = LogLevel.Warning,
        Message = "Webhook from {Source} rejected: missing, invalid or expired signature")]
    private partial void LogWebhookSignatureRejected(string source);

    [LoggerMessage(EventId = 1302, EventName = "WebhookSecretMissing", Level = LogLevel.Critical,
        Message = "Webhook from {Source} refused: no signing secret is configured")]
    private partial void LogWebhookSecretMissing(string source);

    [LoggerMessage(EventId = 1303, EventName = "WebhookEventMismatch", Level = LogLevel.Warning,
        Message = "Webhook event {EventId} does not match order {OrderId}")]
    private partial void LogWebhookEventMismatch(string eventId, int orderId);

    [LoggerMessage(EventId = 1401, EventName = "RateLimited", Level = LogLevel.Warning,
        Message = "Rate limit {Policy} rejected user {UserId} on {Path}")]
    private partial void LogRateLimited(string policy, string userId, string path);

    [LoggerMessage(EventId = 1501, EventName = "RoleChanged", Level = LogLevel.Warning,
        Message = "User {ActorId} changed the role of user {UserId} from {OldRole} to {NewRole}")]
    private partial void LogRoleChanged(int actorId, int userId, string oldRole, string newRole);

    [LoggerMessage(EventId = 1601, EventName = "FraudScreeningUnavailable", Level = LogLevel.Warning,
        Message = "Fraud screening unavailable ({Reason}): order held for review")]
    private partial void LogFraudScreeningUnavailable(string reason);

    [LoggerMessage(EventId = 1701, EventName = "UnhandledException", Level = LogLevel.Error,
        Message = "Unhandled {ExceptionType} on {Method} {Path}")]
    private partial void LogUnhandledException(string exceptionType, string method, string path);
}

/// <summary>
/// FIX (ch10): every 403 produced by an authorization policy becomes a security event,
/// without touching a single endpoint. The default handler still writes the response.
/// </summary>
public sealed class SecurityEventsAuthorizationResultHandler(SecurityEvents events) : IAuthorizationMiddlewareResultHandler
{
    private readonly AuthorizationMiddlewareResultHandler _default = new();

    public Task HandleAsync(RequestDelegate next, HttpContext context, AuthorizationPolicy policy, PolicyAuthorizationResult authorizeResult)
    {
        if (authorizeResult.Forbidden)
            events.AccessDenied(context.User.FindFirstValue("sub"), context.Request.Method, context.Request.Path);

        return _default.HandleAsync(next, context, policy, authorizeResult);
    }
}

public static class SecurityLoggingExtensions
{
    public const string RedactionKeySetting = "Logging:RedactionKey";

    // FIX (ch10): security events, redaction of classified data, and machine-readable logs outside Development.
    public static void AddSecurityLogging(this WebApplicationBuilder builder)
    {
        builder.Services.AddSingleton<SecurityEvents>();
        builder.Services.AddSingleton<IAuthorizationMiddlewareResultHandler, SecurityEventsAuthorizationResultHandler>();

        // Redaction runs inside the logging pipeline, before any provider (console, file, OpenTelemetry) sees the value.
        builder.Logging.EnableRedaction();
        builder.Services.AddRedaction(redaction =>
        {
            redaction.SetRedactor<ErasingRedactor>(new DataClassificationSet(VulnShopTaxonomy.Secret));

            // Personal data is pseudonymized: the same user name always gives the same opaque value,
            // so "50 failures for one account" is still visible, but the account name is not.
            // The key is a secret like any other (chapter 5). Without one, personal data is erased.
            if (builder.Configuration[RedactionKeySetting] is { Length: >= 44 } key)
            {
#pragma warning disable EXTEXP0002 // HmacRedactor is marked experimental in Microsoft.Extensions.Compliance.Redaction 10.x
                redaction.SetHmacRedactor(o =>
                {
                    o.Key = key;
                    o.KeyId = 1;
                }, new DataClassificationSet(VulnShopTaxonomy.Personal));
#pragma warning restore EXTEXP0002
            }
            else
            {
                redaction.SetRedactor<ErasingRedactor>(new DataClassificationSet(VulnShopTaxonomy.Personal));
            }
        });

        // One JSON object per line: line breaks inside values are escaped, and log tools can parse every field.
        if (!builder.Environment.IsDevelopment()) builder.Logging.AddJsonConsole();
    }
}
