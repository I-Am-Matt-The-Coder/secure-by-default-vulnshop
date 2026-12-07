using Microsoft.EntityFrameworkCore;
using VulnShop.Auth;
using VulnShop.Data;

namespace VulnShop.Features.Addresses;

// Chapter 13: the address book, the feature that shipped after the rest of the book and before the pentest.

// FIX (ch13, VS-02 and VS-04): what a customer may send. No owner, no verification flag, no courier notes.
public sealed record AddressRequest(string Label, string Recipient, string Line1, string City, string PostalCode, string Country, string? Phone);

// FIX (ch13, VS-04): what a customer may see. Internal fields stay on the server.
public sealed record AddressDto(int Id, string Label, string Recipient, string Line1, string City, string PostalCode, string Country, string? Phone, bool IsVerified)
{
    public static AddressDto From(Address a) =>
        new(a.Id, a.Label, a.Recipient, a.Line1, a.City, a.PostalCode, a.Country, a.Phone, a.IsVerified);
}

public static class AddressEndpoints
{
    public const int MaxAddressesPerCustomer = 10;

    public static void MapVulnerableAddressBook(this RouteGroupBuilder group)
    {
        // VULNERABLE (ch13, VS-04): the entity goes straight to JSON, owner id and courier notes included.
        group.MapGet("/addresses", async (HttpContext http, AppDbContext db) =>
        {
            var userId = http.User.UserId();
            return Results.Ok(await db.Addresses.Where(a => a.OwnerId == userId).ToListAsync());
        });

        // VULNERABLE (ch13, VS-01): the list is filtered by owner, the single address is not. Change the id, read anyone's.
        group.MapGet("/addresses/{id:int}", async (int id, AppDbContext db) =>
            await db.Addresses.FindAsync(id) is { } address ? Results.Ok(address) : Results.NotFound());

        // VULNERABLE (ch13, VS-03): no limits on the fields and no limit on how many addresses a customer keeps.
        group.MapPost("/addresses", async (Address body, HttpContext http, AppDbContext db) =>
        {
            body.Id = 0;
            body.OwnerId = http.User.UserId();
            db.Addresses.Add(body);
            await db.SaveChangesAsync();
            return Results.Created($"/vulnerable/ch13/addresses/{body.Id}", body);
        });

        // VULNERABLE (ch13, VS-01 and VS-02): any id, and every property of the entity is copied from the body,
        // OwnerId and IsVerified included ("SetValues saves us twenty lines").
        group.MapPut("/addresses/{id:int}", async (int id, Address body, AppDbContext db) =>
        {
            var address = await db.Addresses.FindAsync(id);
            if (address is null) return Results.NotFound();
            body.Id = id;
            db.Entry(address).CurrentValues.SetValues(body);
            await db.SaveChangesAsync();
            return Results.Ok(address);
        });
    }

    public static void MapAddressBook(this RouteGroupBuilder group)
    {
        group.MapGet("/addresses", async (HttpContext http, AppDbContext db) =>
        {
            var userId = http.User.UserId();
            var addresses = await db.Addresses.Where(a => a.OwnerId == userId).OrderBy(a => a.Id).ToListAsync();
            return Results.Ok(addresses.Select(AddressDto.From));
        });

        // FIX (ch13, VS-01): the owner is part of the query, so another customer's address simply does not exist (404).
        group.MapGet("/addresses/{id:int}", async (int id, HttpContext http, AppDbContext db) =>
            await FindOwn(db, id, http.User.UserId()) is { } address ? Results.Ok(AddressDto.From(address)) : Results.NotFound());

        group.MapPost("/addresses", async (AddressRequest request, HttpContext http, AppDbContext db) =>
        {
            // FIX (ch13, VS-03): limits on every field, and on the size of the address book.
            if (Validate(request) is { } errors) return Results.ValidationProblem(errors);
            var userId = http.User.UserId();
            if (await db.Addresses.CountAsync(a => a.OwnerId == userId) >= MaxAddressesPerCustomer)
                return Results.ValidationProblem(new Dictionary<string, string[]>
                {
                    ["addresses"] = [$"An address book holds at most {MaxAddressesPerCustomer} addresses."],
                });

            var address = new Address
            {
                OwnerId = userId, // FIX (ch13, VS-02): from the token, never from the body
                Label = "", Recipient = "", Line1 = "", City = "", PostalCode = "", Country = "",
            };
            Apply(request, address);
            db.Addresses.Add(address);
            await db.SaveChangesAsync();
            return Results.Created($"/api/addresses/{address.Id}", AddressDto.From(address));
        });

        group.MapPut("/addresses/{id:int}", async (int id, AddressRequest request, HttpContext http, AppDbContext db) =>
        {
            if (Validate(request) is { } errors) return Results.ValidationProblem(errors);
            var address = await FindOwn(db, id, http.User.UserId());
            if (address is null) return Results.NotFound();

            // FIX (ch13, VS-02): copy the fields a customer may change, by name. A changed address is no longer verified.
            Apply(request, address);
            address.IsVerified = false;
            await db.SaveChangesAsync();
            return Results.Ok(AddressDto.From(address));
        });

        group.MapDelete("/addresses/{id:int}", async (int id, HttpContext http, AppDbContext db) =>
        {
            var deleted = await db.Addresses.Where(a => a.Id == id && a.OwnerId == http.User.UserId()).ExecuteDeleteAsync();
            return deleted == 1 ? Results.NoContent() : Results.NotFound();
        });
    }

    private static Task<Address?> FindOwn(AppDbContext db, int id, int userId) =>
        db.Addresses.SingleOrDefaultAsync(a => a.Id == id && a.OwnerId == userId);

    private static void Apply(AddressRequest r, Address a)
    {
        a.Label = r.Label.Trim();
        a.Recipient = r.Recipient.Trim();
        a.Line1 = r.Line1.Trim();
        a.City = r.City.Trim();
        a.PostalCode = r.PostalCode.Trim();
        a.Country = r.Country.Trim().ToUpperInvariant();
        a.Phone = string.IsNullOrWhiteSpace(r.Phone) ? null : r.Phone.Trim();
    }

    // FIX (ch13, VS-03): every field has a minimum and a maximum that come from the business (a courier label).
    internal static Dictionary<string, string[]>? Validate(AddressRequest r)
    {
        var errors = new Dictionary<string, string[]>();
        void Check(string name, string? value, int max, bool required = true)
        {
            if (string.IsNullOrWhiteSpace(value)) { if (required) errors[name] = ["Required."]; return; }
            if (value.Length > max) errors[name] = [$"At most {max} characters."];
            else if (value.Any(char.IsControl)) errors[name] = ["Control characters are not allowed."];
        }

        Check("label", r.Label, 40);
        Check("recipient", r.Recipient, 100);
        Check("line1", r.Line1, 200);
        Check("city", r.City, 100);
        Check("postalCode", r.PostalCode, 16);
        Check("phone", r.Phone, 32, required: false);
        if (r.Country is null || r.Country.Trim().Length != 2 || !r.Country.Trim().All(char.IsAsciiLetter))
            errors["country"] = ["A two-letter ISO 3166 country code."];
        return errors.Count == 0 ? null : errors;
    }
}
