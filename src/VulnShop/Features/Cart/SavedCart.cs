using System.Text.Json;
using System.Text.Json.Serialization;

namespace VulnShop.Features.Cart;

/// <summary>
/// A cart line. Since gift cards arrived, a line is either a product or a gift card,
/// so the saved cart has to remember which kind each line is.
/// </summary>
// FIX (ch09): System.Text.Json only creates the derived types listed here, by a short name.
// "kind": "product" or "giftcard"; any other value, or a .NET type name, is an error.
[JsonPolymorphic(TypeDiscriminatorPropertyName = "kind")]
[JsonDerivedType(typeof(ProductLine), "product")]
[JsonDerivedType(typeof(GiftCardLine), "giftcard")]
public abstract class CartLine;

public sealed class ProductLine : CartLine
{
    public int ProductId { get; set; }
    public int Quantity { get; set; }
}

public sealed class GiftCardLine : CartLine
{
    public decimal Amount { get; set; }
}

/// <summary>What the front end sends when the customer clicks "save my cart for later".</summary>
public sealed record SaveCartRequest(List<CartLine> Lines, Dictionary<string, string>? Metadata);

/// <summary>What the front end sends back to restore it: the opaque string it got from "save".</summary>
public sealed record RestoreCartRequest(string Cart);

/// <summary>The vulnerable saved cart, serialized with Json.NET.</summary>
public sealed class LegacySavedCart
{
    public List<CartLine> Lines { get; set; } = [];

    // VULNERABLE (ch09): "anything the front end wants to remember", typed as object.
    // With TypeNameHandling, an object property accepts any type the payload names.
    public Dictionary<string, object?> Metadata { get; set; } = [];
}

/// <summary>The fixed saved cart: plain data, bound to the customer who saved it.</summary>
public sealed class SavedCart
{
    public int UserId { get; set; }
    public List<CartLine> Lines { get; set; } = [];

    // FIX (ch09): metadata is strings, not objects. Nothing in it can become a type.
    public Dictionary<string, string> Metadata { get; set; } = [];
}

/// <summary>The fixed saved-cart format: System.Text.Json, a closed set of types, strict limits.</summary>
public static class SavedCartFormat
{
    public const int MaxLines = 20;
    public const int MaxMetadataEntries = 10;
    public const int MaxMetadataLength = 100;

    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web)
    {
        // A saved cart is small. A deep or huge payload is an attack, not a cart.
        MaxDepth = 8,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    };

    public static string Serialize(SavedCart cart) => JsonSerializer.Serialize(cart, Options);

    /// <summary>Returns null for anything that is not a well-formed, plausible saved cart.</summary>
    public static SavedCart? Deserialize(string json)
    {
        SavedCart? cart;
        try
        {
            cart = JsonSerializer.Deserialize<SavedCart>(json, Options);
        }
        catch (Exception e) when (e is JsonException or NotSupportedException)
        {
            return null; // unknown "kind", unknown property, wrong shape: not a cart we wrote
        }

        return cart is not null && IsPlausible(cart.Lines, cart.Metadata) ? cart : null;
    }

    public static bool IsPlausible(List<CartLine>? lines, Dictionary<string, string>? metadata) =>
        lines is { Count: > 0 and <= MaxLines }
        && lines.All(l => l switch
        {
            ProductLine p => p.Quantity is >= 1 and <= 10,
            GiftCardLine g => g.Amount is >= 5m and <= 500m,
            _ => false,
        })
        && (metadata is null || (metadata.Count <= MaxMetadataEntries
            && metadata.All(kv => kv.Key.Length <= 40 && kv.Value.Length <= MaxMetadataLength)));
}
