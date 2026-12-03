using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace VulnShop.Security;

/// <summary>
/// Signatures for payment webhooks, in the scheme most providers use (Stripe's is the best known):
/// header <c>Payment-Signature: t=&lt;unix seconds&gt;,v1=&lt;hex HMAC-SHA256 of "t.body"&gt;</c>.
/// The timestamp is inside the signed text, so it cannot be changed to make an old delivery look new.
/// </summary>
public static class WebhookSignature
{
    public const string HeaderName = "Payment-Signature";

    /// <summary>How far the signed timestamp may be from our clock. Older deliveries are replays.</summary>
    public static readonly TimeSpan Tolerance = TimeSpan.FromMinutes(5);

    public static string Sign(string body, string secret, DateTimeOffset time)
    {
        var timestamp = time.ToUnixTimeSeconds();
        return $"t={timestamp},v1={Convert.ToHexStringLower(Compute(timestamp, body, secret))}";
    }

    // FIX (ch09): authenticate the exact bytes we received, check the timestamp, compare in constant time.
    public static bool IsValid(string? header, string body, string secret, DateTimeOffset now)
    {
        if (string.IsNullOrEmpty(header)) return false;

        long? timestamp = null;
        var signatures = new List<string>();
        foreach (var part in header.Split(',', StringSplitOptions.TrimEntries))
        {
            if (part.StartsWith("t=", StringComparison.Ordinal)
                && long.TryParse(part.AsSpan(2), NumberStyles.None, CultureInfo.InvariantCulture, out var t))
                timestamp = t;
            else if (part.StartsWith("v1=", StringComparison.Ordinal))
                signatures.Add(part[3..]); // more than one during a secret rotation
        }
        if (timestamp is null || signatures.Count == 0) return false;

        var age = now - DateTimeOffset.FromUnixTimeSeconds(timestamp.Value);
        if (age.Duration() > Tolerance) return false;

        var expected = Compute(timestamp.Value, body, secret);
        foreach (var signature in signatures)
        {
            byte[] actual;
            try { actual = Convert.FromHexString(signature); }
            catch (FormatException) { continue; }

            // Never ==: FixedTimeEquals takes the same time wherever the first wrong byte is.
            if (CryptographicOperations.FixedTimeEquals(expected, actual)) return true;
        }
        return false;
    }

    private static byte[] Compute(long timestamp, string body, string secret) =>
        HMACSHA256.HashData(Encoding.UTF8.GetBytes(secret), Encoding.UTF8.GetBytes($"{timestamp}.{body}"));
}
