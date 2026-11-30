using Microsoft.EntityFrameworkCore;
using VulnShop.Data;

namespace VulnShop.Features.Products;

public sealed record ProductDto(int Id, string Name, decimal Price)
{
    public static ProductDto From(Product p) => new(p.Id, p.Name, p.Price);
}

public static class SearchEndpoints
{
    public const int MaxQueryLength = 100;

    // VULNERABLE (ch06): the search text and the sort column are pasted into the SQL string.
    // FromSqlRaw sends it as is, so ' UNION SELECT ... FROM Users -- returns the users table.
    public static void MapVulnerableSearch(this RouteGroupBuilder group) =>
        group.MapGet("/products/search", async (string? q, string? sort, AppDbContext db) =>
        {
            var sql = $"SELECT * FROM Products WHERE Name LIKE '%{q}%' ORDER BY {sort ?? "Name"}";
            var products = await db.Products.FromSqlRaw(sql).AsNoTracking().ToListAsync();
            return Results.Ok(products.Select(ProductDto.From));
        }).AllowAnonymous();

    // FIX (ch06): values travel as parameters, and the sort column comes from a fixed list.
    public static void MapSearch(this RouteGroupBuilder group) =>
        group.MapGet("/products/search", async (string? q, string? sort, AppDbContext db) =>
        {
            q ??= "";
            if (q.Length > MaxQueryLength) return Results.BadRequest();

            // FromSql takes a FormattableString: {pattern} becomes a DbParameter, not text in the query.
            var pattern = $"%{q}%";
            var query = db.Products.FromSql($"SELECT * FROM Products WHERE Name LIKE {pattern}");

            // Column names can't be parameters: map the few values we accept to code we wrote.
            IQueryable<Product>? sorted = sort?.ToLowerInvariant() switch
            {
                null or "name" => query.OrderBy(p => p.Name),
                "price" => query.OrderBy(p => p.Price),
                "price-desc" => query.OrderByDescending(p => p.Price),
                _ => null,
            };
            if (sorted is null) return Results.BadRequest();

            var products = await sorted.AsNoTracking().ToListAsync();
            return Results.Ok(products.Select(ProductDto.From));
        }).AllowAnonymous();
}
