using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.WebUtilities;
using VulnShop.Data;
using VulnShop.Security;

namespace VulnShop.Features.Receipts;

public sealed record ReceiptDto(int OrderId, decimal Total, string ShippingAddress, DateTimeOffset CreatedAt)
{
    public static ReceiptDto From(Order o) => new(o.Id, o.Total, o.ShippingAddress, o.CreatedAt);
}

/// <summary>
/// "Share your receipt" links: anyone with the link can open the receipt without logging in,
/// so the token in the link is the only thing that protects the shipping address.
/// </summary>
public static class ReceiptEndpoints
{
    /// <summary>Purpose string: isolates these tokens from every other use of Data Protection in the app.</summary>
    public const string Purpose = "VulnShop.Receipts.v1";

    public static readonly TimeSpan LinkLifetime = TimeSpan.FromDays(7);

    public static void MapVulnerableReceipts(this RouteGroupBuilder group)
    {
        group.MapPost("/orders/{id:int}/share", (int id, AppDbContext db, HttpContext http, IAuthorizationService authz) =>
            Share(id, db, http, authz, orderId =>
                // VULNERABLE (ch05): Base64 is an encoding, not encryption. Anyone can decode the token,
                // change the number and encode it again.
                WebEncoders.Base64UrlEncode(Encoding.UTF8.GetBytes($"order:{orderId}")), "/vulnerable/ch05"));

        group.MapGet("/receipts/{token}", async (string token, AppDbContext db) =>
        {
            int orderId;
            try
            {
                var text = Encoding.UTF8.GetString(WebEncoders.Base64UrlDecode(token));
                if (!text.StartsWith("order:") || !int.TryParse(text["order:".Length..], out orderId)) return Results.NotFound();
            }
            catch (FormatException) { return Results.NotFound(); }

            var order = await db.Orders.FindAsync(orderId);
            return order is null ? Results.NotFound() : Results.Ok(ReceiptDto.From(order));
        }).AllowAnonymous();
    }

    public static void MapReceipts(this RouteGroupBuilder group)
    {
        // FIX (ch05): the token is encrypted and authenticated by ASP.NET Core Data Protection, and it expires.
        // Changing one character makes Unprotect throw, so tokens cannot be forged or edited.
        group.MapPost("/orders/{id:int}/share", (int id, AppDbContext db, HttpContext http, IAuthorizationService authz, IDataProtectionProvider provider) =>
            Share(id, db, http, authz, orderId =>
                Protector(provider).Protect(orderId.ToString(), LinkLifetime), "/api"));

        group.MapGet("/receipts/{token}", async (string token, AppDbContext db, IDataProtectionProvider provider) =>
        {
            int orderId;
            try
            {
                orderId = int.Parse(Protector(provider).Unprotect(token));
            }
            catch (CryptographicException)
            {
                return Results.NotFound(); // forged, edited, expired or signed with a key we no longer have
            }

            var order = await db.Orders.FindAsync(orderId);
            return order is null ? Results.NotFound() : Results.Ok(ReceiptDto.From(order));
        }).AllowAnonymous();
    }

    public static ITimeLimitedDataProtector Protector(IDataProtectionProvider provider) =>
        provider.CreateProtector(Purpose).ToTimeLimitedDataProtector();

    private static async Task<IResult> Share(int id, AppDbContext db, HttpContext http, IAuthorizationService authz,
        Func<int, string> createToken, string prefix)
    {
        // Only the owner can create a link for an order (chapter 2).
        var order = await db.Orders.FindAsync(id);
        if (order is null || !(await authz.AuthorizeAsync(http.User, order, Policies.OrderOwner)).Succeeded)
            return Results.NotFound();

        var token = createToken(order.Id);
        return Results.Ok(new { token, url = $"{prefix}/receipts/{token}" });
    }
}
