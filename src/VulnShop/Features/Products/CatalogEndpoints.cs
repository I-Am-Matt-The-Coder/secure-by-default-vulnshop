namespace VulnShop.Features.Products;

public enum ProductSort { Name, PriceAscending, PriceDescending }

public sealed record CatalogItem(int Id, string Name, decimal Price);

public static class CatalogEndpoints
{
    private static readonly CatalogItem[] Catalog =
    [
        new(1, "Mechanical keyboard", 129.00m),
        new(2, "Noise-cancelling headphones", 249.00m),
        new(3, "Very large coffee mug", 15.50m),
    ];

    // The public product catalog. It is the same endpoint in both configurations of chapter 3:
    // what changes is what the pipeline shows the world when this handler throws.
    public static void MapCatalogEndpoints(this IEndpointRouteBuilder app) =>
        app.MapGet("/api/products", (string? sort) =>
        {
            // Enum.Parse throws ArgumentException on an unknown value such as ?sort=cheapest.
            // Validating input properly is chapter 11; chapter 3 is about what an unexpected
            // exception reveals to the caller.
            var order = sort is null ? ProductSort.Name : Enum.Parse<ProductSort>(sort, ignoreCase: true);
            IEnumerable<CatalogItem> items = order switch
            {
                ProductSort.PriceAscending => Catalog.OrderBy(p => p.Price),
                ProductSort.PriceDescending => Catalog.OrderByDescending(p => p.Price),
                _ => Catalog.OrderBy(p => p.Name),
            };
            return Results.Ok(items);
        }).AllowAnonymous();
}
