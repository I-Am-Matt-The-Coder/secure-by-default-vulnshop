using System.Globalization;
using System.Security.Claims;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.RateLimiting;

namespace VulnShop.Security;

/// <summary>One limit, read from configuration ("RateLimits:Checkout", "RateLimits:CouponCheck").</summary>
public sealed class RateLimitOptions
{
    public int PermitLimit { get; set; } = 10;
    public int WindowSeconds { get; set; } = 60;
}

// FIX (ch07): rate limits are part of the design of an endpoint, like its authorization policy.
public static class RateLimits
{
    public const string Checkout = "checkout";
    public const string CouponCheck = "coupon-check";
    public const string Login = "login";
    public const string Assistant = "assistant";
    private const int SegmentsPerWindow = 6; // a 60-second window slides every 10 seconds

    public static IServiceCollection AddVulnShopRateLimits(this IServiceCollection services, IConfiguration config)
    {
        var checkout = Read(config, "Checkout", permitLimit: 10);
        var couponCheck = Read(config, "CouponCheck", permitLimit: 5);
        var login = Read(config, "Login", permitLimit: 10);
        var assistant = Read(config, "Assistant", permitLimit: 10);

        return services.AddRateLimiter(options =>
        {
            RateLimitOptions WindowOf(string? policy) => policy switch
            {
                CouponCheck => couponCheck,
                Login => login,
                Assistant => assistant,
                _ => checkout,
            };

            options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            options.OnRejected = (context, _) =>
            {
                // Tell well-behaved clients when to come back. Some limiters report it in the lease metadata;
                // the sliding window does not, so fall back to one segment of the endpoint's window,
                // which is when the oldest requests start to expire.
                var policy = context.HttpContext.GetEndpoint()?.Metadata.GetMetadata<EnableRateLimitingAttribute>()?.PolicyName;
                var retryAfter = context.Lease.TryGetMetadata(MetadataName.RetryAfter, out var reported)
                    ? reported
                    : TimeSpan.FromSeconds(WindowOf(policy).WindowSeconds / (double)SegmentsPerWindow);
                context.HttpContext.Response.Headers.RetryAfter =
                    ((int)Math.Ceiling(retryAfter.TotalSeconds)).ToString(CultureInfo.InvariantCulture);

                // FIX (ch10): one rejection is a busy customer. A thousand are an alert.
                context.HttpContext.RequestServices.GetRequiredService<SecurityEvents>().RateLimited(
                    policy ?? "default", context.HttpContext.User.FindFirstValue("sub"), context.HttpContext.Request.Path);
                return ValueTask.CompletedTask;
            };

            options.AddPolicy(Checkout, http => PerCaller(http, checkout));
            options.AddPolicy(CouponCheck, http => PerCaller(http, couponCheck));
            // FIX (ch12): every question costs real money at the model provider. One bucket per customer.
            options.AddPolicy(Assistant, http => PerCaller(http, assistant));
            // FIX (ch08): the login endpoint is anonymous by definition, so its bucket is the client address.
            options.AddPolicy(Login, http => Sliding($"ip:{http.Connection.RemoteIpAddress}", login));
        });
    }

    // One bucket per user, so one noisy customer cannot lock everybody else out.
    // Anonymous callers (none today, the fallback policy rejects them) would share a bucket per IP address.
    private static RateLimitPartition<string> PerCaller(HttpContext http, RateLimitOptions limit) =>
        Sliding(PartitionKey(http), limit);

    private static RateLimitPartition<string> Sliding(string key, RateLimitOptions limit) =>
        RateLimitPartition.GetSlidingWindowLimiter(key, _ => new SlidingWindowRateLimiterOptions
        {
            PermitLimit = limit.PermitLimit,
            Window = TimeSpan.FromSeconds(limit.WindowSeconds),
            SegmentsPerWindow = SegmentsPerWindow,
            QueueLimit = 0, // reject at once instead of holding requests in memory
        });

    private static string PartitionKey(HttpContext http) =>
        http.User.FindFirstValue("sub") is { } userId
            ? $"user:{userId}"
            : $"ip:{http.Connection.RemoteIpAddress}";

    private static RateLimitOptions Read(IConfiguration config, string name, int permitLimit) =>
        config.GetSection($"RateLimits:{name}").Get<RateLimitOptions>() ?? new RateLimitOptions { PermitLimit = permitLimit };
}
