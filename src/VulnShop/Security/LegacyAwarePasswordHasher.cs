using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Identity;
using VulnShop.Data;

namespace VulnShop.Security;

/// <summary>
/// FIX (ch05): new passwords use ASP.NET Core Identity's PasswordHasher (salted PBKDF2).
/// Old unsalted SHA-256 hashes still verify once, and the login endpoint replaces them
/// with a modern hash, so the legacy format disappears as users sign in.
/// </summary>
public sealed partial class LegacyAwarePasswordHasher : IPasswordHasher<User>
{
    private readonly PasswordHasher<User> _modern = new();

    public string HashPassword(User user, string password) => _modern.HashPassword(user, password);

    public PasswordVerificationResult VerifyHashedPassword(User user, string hashedPassword, string providedPassword)
    {
        if (!IsLegacySha256(hashedPassword))
            return _modern.VerifyHashedPassword(user, hashedPassword, providedPassword);

        var expected = Convert.FromHexString(hashedPassword);
        var actual = SHA256.HashData(Encoding.UTF8.GetBytes(providedPassword));
        return CryptographicOperations.FixedTimeEquals(expected, actual)
            ? PasswordVerificationResult.SuccessRehashNeeded
            : PasswordVerificationResult.Failed;
    }

    public static bool IsLegacySha256(string hash) => LegacyFormat().IsMatch(hash);

    [GeneratedRegex("^[0-9a-f]{64}$")]
    private static partial Regex LegacyFormat();
}
