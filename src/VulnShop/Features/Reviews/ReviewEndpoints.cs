using System.Text;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.EntityFrameworkCore;
using VulnShop.Auth;
using VulnShop.Data;

namespace VulnShop.Features.Reviews;

public sealed record ReviewDto(string Author, string Text);

public sealed record NewReview(string Text);

public static class ReviewEndpoints
{
    public const int MaxReviewLength = 500;

    // Reviews are stored exactly as written. Encoding is the job of the code that outputs them,
    // because only that code knows the context (HTML, attribute, JavaScript, URL).
    public static void MapReviewSubmission(this RouteGroupBuilder group) =>
        group.MapPost("/products/{id:int}/reviews", async (int id, NewReview review, AppDbContext db, HttpContext http) =>
        {
            if (string.IsNullOrWhiteSpace(review.Text) || review.Text.Length > MaxReviewLength) return Results.BadRequest();
            if (!await db.Products.AnyAsync(p => p.Id == id)) return Results.NotFound();

            db.Reviews.Add(new Review
            {
                ProductId = id,
                Author = http.User.Identity?.Name ?? "anonymous",
                Text = review.Text,
                CreatedAt = DateTimeOffset.UtcNow,
            });
            await db.SaveChangesAsync();
            return Results.Created();
        });

    // VULNERABLE (ch06): HTML built by concatenating strings. A review that contains markup
    // becomes markup, so <script> runs in the browser of everyone who opens the page (stored XSS).
    public static void MapVulnerableReviewPage(this RouteGroupBuilder group) =>
        group.MapGet("/products/{id:int}/reviews/page", async (int id, AppDbContext db) =>
        {
            var product = await db.Products.FindAsync(id);
            if (product is null) return Results.NotFound();

            var html = new StringBuilder($"<!DOCTYPE html><html><body><h1>Reviews for {product.Name}</h1><ul>");
            foreach (var r in await db.Reviews.Where(r => r.ProductId == id).OrderBy(r => r.Id).ToListAsync())
                html.Append($"<li><strong>{r.Author}</strong>: {r.Text}</li>");
            html.Append("</ul></body></html>");
            return Results.Content(html.ToString(), "text/html");
        }).AllowAnonymous();

    // FIX (ch06): the page is a Razor component, and Razor encodes everything it outputs.
    public static void MapReviewPage(this RouteGroupBuilder group) =>
        group.MapGet("/products/{id:int}/reviews/page", async Task<IResult> (int id, AppDbContext db) =>
        {
            var product = await db.Products.FindAsync(id);
            if (product is null) return Results.NotFound();

            var reviews = await db.Reviews.Where(r => r.ProductId == id).OrderBy(r => r.Id)
                .Select(r => new ReviewDto(r.Author, r.Text)).ToListAsync();
            return new RazorComponentResult<ReviewsPage>(new { ProductName = product.Name, Reviews = reviews });
        }).AllowAnonymous();
}
