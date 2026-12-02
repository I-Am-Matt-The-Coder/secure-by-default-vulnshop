using Microsoft.AspNetCore.Identity;
using VulnShop.Data;

namespace VulnShop.Security;

/// <summary>
/// FIX (ch08): account lockout with ASP.NET Core Identity's default numbers
/// (5 failed attempts, 5 minutes). VulnShop keeps its own users table, so it implements
/// the same rule that Identity applies with <c>lockoutOnFailure: true</c>.
/// </summary>
public static class LoginProtection
{
    public const int MaxFailedAccessAttempts = 5;
    public static readonly TimeSpan LockoutDuration = TimeSpan.FromMinutes(5);

    /// <summary>A user that does not exist, with a real PBKDF2 hash, so unknown user names cost the same time.</summary>
    public static readonly User DummyUser = new() { UserName = "", Email = "", Role = "", PasswordHash = "" };
    public static readonly string DummyHash = new PasswordHasher<User>().HashPassword(DummyUser, Guid.NewGuid().ToString());

    /// <summary>One answer for "no such user", "wrong password" and "locked out".</summary>
    public static IResult Rejected() => Results.Unauthorized();

    public static void RecordFailure(User user, DateTimeOffset now)
    {
        user.AccessFailedCount++;
        if (user.AccessFailedCount < MaxFailedAccessAttempts) return;

        user.LockoutEnd = now + LockoutDuration;
        user.AccessFailedCount = 0;
    }

    public static void RecordSuccess(User user)
    {
        user.AccessFailedCount = 0;
        user.LockoutEnd = null;
    }
}
