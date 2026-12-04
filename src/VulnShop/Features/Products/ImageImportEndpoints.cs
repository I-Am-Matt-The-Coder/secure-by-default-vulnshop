using Microsoft.Extensions.Options;
using VulnShop.Security;

namespace VulnShop.Features.Products;

public sealed record ImportImageRequest(string Url);

public static class ImageImportEndpoints
{
    public const string NaiveClient = "naive";
    public const string HardenedClient = "hardened-image-fetcher";

    // VULNERABLE (ch02, SSRF): the server fetches whatever URL the user sends and echoes part of the body.
    // http://169.254.169.254/latest/meta-data/ on a cloud VM, or http://localhost:8080/internal, both work.
    public static void MapVulnerableImageImport(this RouteGroupBuilder group) =>
        group.MapPost("/products/import-image", async (ImportImageRequest request, IHttpClientFactory factory) =>
        {
            var client = factory.CreateClient(NaiveClient);
            var body = await client.GetStringAsync(request.Url);
            return Results.Ok(new { bytes = body.Length, preview = body[..Math.Min(body.Length, 500)] });
        });

    // FIX (ch02): allowlist before the request, address check at connect time, no redirects,
    // size and content-type limits, and no echo of the response body.
    public static void MapImageImport(this RouteGroupBuilder group) =>
        group.MapPost("/products/import-image", async (
            ImportImageRequest request, IHttpClientFactory factory, IOptions<OutboundUrlOptions> options, SecurityEvents events) =>
        {
            if (!OutboundUrlPolicy.TryValidate(request.Url, options.Value, out var uri, out var error))
            {
                // FIX (ch10): log the host and the reason, not the URL. A URL can carry credentials
                // (https://user:password@...), tokens in the query string, or a customer's data.
                events.OutboundUrlBlocked(Uri.TryCreate(request.Url, UriKind.Absolute, out var rejected) ? rejected.IdnHost : null, error!);
                return Results.Problem(error, statusCode: StatusCodes.Status400BadRequest);
            }

            var client = factory.CreateClient(HardenedClient);
            using var response = await client.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead);
            if (!response.IsSuccessStatusCode)
                return Results.Problem("The image could not be downloaded.", statusCode: StatusCodes.Status502BadGateway);

            var mediaType = response.Content.Headers.ContentType?.MediaType;
            if (mediaType is null || !mediaType.StartsWith("image/", StringComparison.OrdinalIgnoreCase))
                return Results.Problem("The URL did not return an image.", statusCode: StatusCodes.Status400BadRequest);

            var max = options.Value.MaxResponseBytes;
            if (response.Content.Headers.ContentLength > max)
                return Results.Problem("The image is too large.", statusCode: StatusCodes.Status400BadRequest);

            await using var stream = await response.Content.ReadAsStreamAsync();
            var buffer = new byte[max + 1];
            var total = 0;
            int read;
            while ((read = await stream.ReadAsync(buffer.AsMemory(total))) > 0)
            {
                total += read;
                if (total > max)
                    return Results.Problem("The image is too large.", statusCode: StatusCodes.Status400BadRequest);
            }

            // A real app would store the bytes; the point here is that nothing from the body goes back to the caller.
            return Results.Ok(new { bytes = total, contentType = mediaType });
        });
}
