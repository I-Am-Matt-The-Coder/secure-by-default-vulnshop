using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.WebUtilities;
using Newtonsoft.Json;
using VulnShop.Auth;
using VulnShop.Data;
using VulnShop.Security;

namespace VulnShop.Features.Cart;

/// <summary>
/// "Save my cart for later": the server hands the front end a string, the front end keeps it
/// (local storage, a cookie, an email link) and sends it back days later to restore the cart.
/// Whatever comes back has been in the client's hands the whole time.
/// </summary>
public static class SavedCartEndpoints
{
    /// <summary>Purpose string: these tokens cannot be confused with receipt links or anything else.</summary>
    public const string Purpose = "VulnShop.SavedCart.v1";

    public static readonly TimeSpan Lifetime = TimeSpan.FromDays(30);

#pragma warning disable CA2326, CA2327 // VULNERABLE (ch09): the analyzers catch this; suppressed on purpose for the demo.
    // VULNERABLE (ch09): the setting that made "Could not create an instance of type CartLine" go away.
    // TypeNameHandling.Auto writes and READS "$type" with a .NET type name wherever the declared type
    // is abstract or object, so the payload decides which classes the server creates.
    private static readonly JsonSerializerSettings LegacySettings = new() { TypeNameHandling = TypeNameHandling.Auto };
#pragma warning restore CA2326, CA2327

    public static void MapVulnerableSavedCart(this RouteGroupBuilder group)
    {
        group.MapPost("/cart/save", (SaveCartRequest request) =>
        {
            var cart = new LegacySavedCart
            {
                Lines = request.Lines,
                Metadata = (request.Metadata ?? []).ToDictionary(kv => kv.Key, kv => (object?)kv.Value),
            };
            // VULNERABLE (ch09): base64 is not a signature. The client can decode, edit and re-encode it.
            var json = JsonConvert.SerializeObject(cart, LegacySettings);
            return Results.Ok(new { cart = WebEncoders.Base64UrlEncode(Encoding.UTF8.GetBytes(json)) });
        });

        group.MapPost("/cart/restore", async (RestoreCartRequest request, AppDbContext db) =>
        {
            LegacySavedCart? cart;
            try
            {
                var json = Encoding.UTF8.GetString(WebEncoders.Base64UrlDecode(request.Cart));
                // VULNERABLE (ch09): untrusted data, deserialized with type names honored. By the time this
                // line returns, every constructor and setter of every type in the payload has already run.
                cart = JsonConvert.DeserializeObject<LegacySavedCart>(json, LegacySettings);
            }
            catch (Exception e) when (e is FormatException or JsonException)
            {
                return Results.BadRequest();
            }

            return cart is null ? Results.BadRequest() : Results.Ok(await Summarize(cart.Lines, cart.Metadata.Keys, db));
        });
    }

    public static void MapSavedCart(this RouteGroupBuilder group)
    {
        group.MapPost("/cart/save", (SaveCartRequest request, HttpContext http, IDataProtectionProvider provider) =>
        {
            if (!SavedCartFormat.IsPlausible(request.Lines, request.Metadata)) return Results.BadRequest();

            var cart = new SavedCart { UserId = http.User.UserId(), Lines = request.Lines, Metadata = request.Metadata ?? [] };
            // FIX (ch09): the cart leaves the server encrypted and authenticated (Data Protection, chapter 5),
            // with an expiry. The client can store it, but any change makes it unreadable.
            var token = Protector(provider).Protect(SavedCartFormat.Serialize(cart), Lifetime);
            return Results.Ok(new { cart = token });
        });

        group.MapPost("/cart/restore", async (RestoreCartRequest request, HttpContext http, IDataProtectionProvider provider, AppDbContext db) =>
        {
            string json;
            try
            {
                // FIX (ch09): first prove we wrote it. Nothing is parsed before this check passes.
                json = Protector(provider).Unprotect(request.Cart);
            }
            catch (CryptographicException)
            {
                return Results.BadRequest(); // not ours, edited, expired, or protected with a retired key
            }

            // FIX (ch09): then parse it with a serializer that only knows our own types.
            var cart = SavedCartFormat.Deserialize(json);
            // FIX (ch09): a saved cart is restored only by the customer who saved it.
            if (cart is null || cart.UserId != http.User.UserId()) return Results.BadRequest();

            return Results.Ok(await Summarize(cart.Lines, cart.Metadata.Keys, db));
        });
    }

    private static ITimeLimitedDataProtector Protector(IDataProtectionProvider provider) =>
        provider.CreateProtector(Purpose).ToTimeLimitedDataProtector();

    private static async Task<object> Summarize(List<CartLine> lines, IEnumerable<string> metadataKeys, AppDbContext db)
    {
        var total = 0m;
        foreach (var line in lines)
        {
            total += line switch
            {
                // Prices always come from the catalog (chapter 1), never from the saved cart.
                ProductLine p => ((await db.Products.FindAsync(p.ProductId))?.Price ?? 0m) * p.Quantity,
                GiftCardLine g => g.Amount,
                _ => 0m,
            };
        }
        return new { lines = lines.Count, total, metadata = metadataKeys.ToArray() };
    }
}
