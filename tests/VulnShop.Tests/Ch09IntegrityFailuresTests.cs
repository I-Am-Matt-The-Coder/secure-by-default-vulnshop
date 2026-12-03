using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using VulnShop.Data;
using VulnShop.Features.Cart;
using VulnShop.Security;

namespace VulnShop.Tests;

// Chapter 9: software or data integrity failures.
// Seed data: order 3 belongs to bob, total 15.50. Products: 1 = keyboard 89.00, 3 = mug 12.50.
public sealed class Ch09IntegrityFailuresTests
{
    // ---------- T21: the saved cart (insecure deserialization) ----------

    /// <summary>A saved cart as an attacker writes it: one real line, and a gadget hidden in the metadata.</summary>
    private static string GadgetCart(string directory) =>
        WebEncoders.Base64UrlEncode(Encoding.UTF8.GetBytes(GadgetJson(directory)));

    private static string GadgetJson(string directory) => JsonSerializer.Serialize(new Dictionary<string, object>
    {
        ["Lines"] = new object[]
        {
            new Dictionary<string, object> { ["$type"] = "VulnShop.Features.Cart.ProductLine, VulnShop", ["ProductId"] = 3, ["Quantity"] = 1 },
        },
        ["Metadata"] = new Dictionary<string, object>
        {
            ["note"] = new Dictionary<string, object>
            {
                ["$type"] = "VulnShop.Features.Admin.ExportOptions, VulnShop",
                ["Directory"] = directory,
            },
        },
    });

    private static string ScratchDirectory() => Path.Combine(Path.GetTempPath(), $"vulnshop-ch09-{Guid.NewGuid():N}");

    private static object MugCart() => new
    {
        lines = new object[] { new { kind = "product", productId = 3, quantity = 2 }, new { kind = "giftcard", amount = 25m } },
        metadata = new Dictionary<string, string> { ["note"] = "birthday" },
    };

    [Fact]
    public async Task Vulnerable_restore_creates_a_type_chosen_by_the_payload()
    {
        using var factory = new VulnShopFactory();
        var alice = await factory.ClientFor("alice");
        var target = ScratchDirectory();

        var response = await alice.PostAsJsonAsync("/vulnerable/ch09/cart/restore", new { cart = GadgetCart(target) });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        // The server created an ExportOptions object and ran its setter, with a path the attacker chose.
        Assert.True(Directory.Exists(target), "The gadget's setter should have run during deserialization.");
        Directory.Delete(target);
    }

    [Fact]
    public async Task Fixed_restore_rejects_a_cart_the_server_did_not_issue()
    {
        using var factory = new VulnShopFactory();
        var alice = await factory.ClientFor("alice");
        var target = ScratchDirectory();

        var response = await alice.PostAsJsonAsync("/api/cart/restore", new { cart = GadgetCart(target) });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.False(Directory.Exists(target));
    }

    [Fact]
    public async Task Fixed_cart_survives_a_save_and_restore()
    {
        using var factory = new VulnShopFactory();
        var alice = await factory.ClientFor("alice");

        var token = await Save(alice);
        var response = await alice.PostAsJsonAsync("/api/cart/restore", new { cart = token });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var json = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(2, json.GetProperty("lines").GetInt32());
        Assert.Equal(50.00m, json.GetProperty("total").GetDecimal()); // 2 mugs at 12.50 + a 25.00 gift card
    }

    [Fact]
    public async Task Fixed_restore_rejects_a_cart_with_one_character_changed()
    {
        using var factory = new VulnShopFactory();
        var alice = await factory.ClientFor("alice");
        var token = await Save(alice);
        var middle = token.Length / 2;
        var tampered = token[..middle] + (token[middle] == 'A' ? 'B' : 'A') + token[(middle + 1)..];

        var response = await alice.PostAsJsonAsync("/api/cart/restore", new { cart = tampered });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Fixed_restore_rejects_another_customers_cart()
    {
        using var factory = new VulnShopFactory();
        var alice = await factory.ClientFor("alice");
        var bob = await factory.ClientFor("bob");
        var alicesCart = await Save(alice);

        var response = await bob.PostAsJsonAsync("/api/cart/restore", new { cart = alicesCart });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public void Saved_cart_format_refuses_type_names_and_unknown_kinds()
    {
        // Even if a payload got past the signature, the serializer only knows "product" and "giftcard".
        var target = ScratchDirectory();
        var gadget = """
            {"userId":1,"lines":[{"kind":"VulnShop.Features.Admin.ExportOptions, VulnShop","directory":"TARGET"}],"metadata":{}}
            """.Replace("TARGET", target.Replace("\\", "\\\\"));
        var objectMetadata = """
            {"userId":1,"lines":[{"kind":"product","productId":3,"quantity":1}],"metadata":{"note":{"$type":"x"}}}
            """;

        Assert.Null(SavedCartFormat.Deserialize(gadget));
        Assert.Null(SavedCartFormat.Deserialize(objectMetadata));
        Assert.Null(SavedCartFormat.Deserialize(GadgetJson(target)));
        Assert.False(Directory.Exists(target));
    }

    private static async Task<string> Save(HttpClient client)
    {
        var response = await client.PostAsJsonAsync("/api/cart/save", MugCart());
        response.EnsureSuccessStatusCode();
        return (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("cart").GetString()!;
    }

    // ---------- T22: the payment webhook ----------

    private const string PaidEvent = """{"id":"evt_1","type":"payment.succeeded","orderId":3,"amount":15.50}""";

    private static HttpRequestMessage Webhook(string url, string body, string? signature)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, url)
        {
            Content = new StringContent(body, Encoding.UTF8, "application/json"),
        };
        if (signature is not null) request.Headers.TryAddWithoutValidation(WebhookSignature.HeaderName, signature);
        return request;
    }

    private static string Secret(VulnShopFactory factory) =>
        factory.Services.GetRequiredService<IConfiguration>()["Payments:WebhookSecret"]!;

    private static async Task<DateTimeOffset?> PaidAt(VulnShopFactory factory, int orderId)
    {
        using var scope = factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        return (await db.Orders.AsNoTracking().SingleAsync(o => o.Id == orderId)).PaidAt;
    }

    [Fact]
    public async Task Vulnerable_webhook_marks_an_order_paid_for_anyone()
    {
        using var factory = new VulnShopFactory();
        var anonymous = factory.CreateClient();

        var response = await anonymous.SendAsync(Webhook("/vulnerable/ch09/webhooks/payments", PaidEvent, signature: null));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.NotNull(await PaidAt(factory, 3));
    }

    [Fact]
    public async Task Fixed_webhook_rejects_an_unsigned_event()
    {
        using var factory = new VulnShopFactory();
        var anonymous = factory.CreateClient();

        var response = await anonymous.SendAsync(Webhook("/api/webhooks/payments", PaidEvent, signature: null));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Null(await PaidAt(factory, 3));
    }

    [Fact]
    public async Task Fixed_webhook_rejects_an_event_signed_with_another_secret()
    {
        using var factory = new VulnShopFactory();
        var signature = WebhookSignature.Sign(PaidEvent, "a-secret-the-attacker-made-up-on-the-spot", DateTimeOffset.UtcNow);

        var response = await factory.CreateClient().SendAsync(Webhook("/api/webhooks/payments", PaidEvent, signature));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Null(await PaidAt(factory, 3));
    }

    [Fact]
    public async Task Fixed_webhook_rejects_a_signed_body_that_was_changed()
    {
        using var factory = new VulnShopFactory();
        var signature = WebhookSignature.Sign(PaidEvent, Secret(factory), DateTimeOffset.UtcNow);
        var changed = PaidEvent.Replace("\"orderId\":3", "\"orderId\":1");

        var response = await factory.CreateClient().SendAsync(Webhook("/api/webhooks/payments", changed, signature));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Null(await PaidAt(factory, 1));
    }

    [Fact]
    public async Task Fixed_webhook_rejects_a_delivery_older_than_five_minutes()
    {
        using var factory = new VulnShopFactory();
        // A genuine, correctly signed delivery, captured and replayed ten minutes later.
        var signature = WebhookSignature.Sign(PaidEvent, Secret(factory), DateTimeOffset.UtcNow.AddMinutes(-10));

        var response = await factory.CreateClient().SendAsync(Webhook("/api/webhooks/payments", PaidEvent, signature));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Fixed_webhook_rejects_an_amount_that_does_not_match_the_order()
    {
        using var factory = new VulnShopFactory();
        var cheap = PaidEvent.Replace("15.50", "0.50");
        var signature = WebhookSignature.Sign(cheap, Secret(factory), DateTimeOffset.UtcNow);

        var response = await factory.CreateClient().SendAsync(Webhook("/api/webhooks/payments", cheap, signature));

        Assert.Equal(HttpStatusCode.UnprocessableEntity, response.StatusCode);
        Assert.Null(await PaidAt(factory, 3));
    }

    [Fact]
    public async Task Fixed_webhook_accepts_a_correctly_signed_event_once()
    {
        using var factory = new VulnShopFactory();
        var client = factory.CreateClient();
        var signature = WebhookSignature.Sign(PaidEvent, Secret(factory), DateTimeOffset.UtcNow);

        var first = await client.SendAsync(Webhook("/api/webhooks/payments", PaidEvent, signature));
        var paidAt = await PaidAt(factory, 3);
        var retry = await client.SendAsync(Webhook("/api/webhooks/payments", PaidEvent, signature));

        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        Assert.NotNull(paidAt);
        Assert.Equal(HttpStatusCode.OK, retry.StatusCode); // acknowledged, so the provider stops retrying...
        using var scope = factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        Assert.Equal(1, await db.ProcessedWebhookEvents.CountAsync(e => e.EventId == "evt_1")); // ...but processed once
        Assert.Equal(paidAt, await PaidAt(factory, 3));
    }

    // ---------- T23: the build pipeline ----------

    [Fact]
    public void Vulnerable_sample_workflow_breaks_the_pipeline_policy()
    {
        var violations = PipelinePolicy.CheckWorkflow(SamplePath("vulnerable", "build.yml"));

        Assert.Contains(violations, v => v.StartsWith("unpinned action", StringComparison.Ordinal));
        Assert.Contains(violations, v => v.StartsWith("no top-level permissions", StringComparison.Ordinal));
        Assert.Contains(violations, v => v.StartsWith("pull_request_target", StringComparison.Ordinal));
        Assert.Contains(violations, v => v.StartsWith("script injection", StringComparison.Ordinal));
    }

    [Fact]
    public void Fixed_sample_workflow_passes_the_pipeline_policy() =>
        Assert.Empty(PipelinePolicy.CheckWorkflow(SamplePath("fixed", "build.yml")));

    [Fact]
    public void Every_workflow_in_the_repository_passes_the_pipeline_policy()
    {
        var workflows = Path.Combine(RepositoryRoot(), ".github", "workflows");
        if (!Directory.Exists(workflows)) return; // no pipeline yet: nothing to check

        foreach (var file in Directory.EnumerateFiles(workflows, "*.y*ml"))
            Assert.Empty(PipelinePolicy.CheckWorkflow(file));
    }

    [Fact]
    public void Repository_treats_insecure_json_settings_as_build_errors()
    {
        var editorConfig = File.ReadAllText(Path.Combine(RepositoryRoot(), ".editorconfig"));

        foreach (var rule in new[] { "CA2326", "CA2327", "CA2328", "CA2329", "CA2330" })
            Assert.Matches($@"dotnet_diagnostic\.{rule}\.severity\s*=\s*error", editorConfig);
    }

    private static string SamplePath(params string[] parts) =>
        Path.Combine([RepositoryRoot(), "samples", "ch09-pipeline", .. parts]);

    private static string RepositoryRoot()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            if (File.Exists(Path.Combine(dir.FullName, "VulnShop.slnx"))) return dir.FullName;
        }
        throw new InvalidOperationException("Could not find the repository root (VulnShop.slnx).");
    }
}

/// <summary>
/// A deliberately small GitHub Actions policy check, line based, no YAML library.
/// It is not a replacement for a real scanner (zizmor, actionlint, OpenSSF Scorecard); it is the
/// four rules from section 9.5, as a test that fails the build when a workflow breaks one of them.
/// </summary>
public static partial class PipelinePolicy
{
    public static IReadOnlyList<string> CheckWorkflow(string path)
    {
        var violations = new List<string>();
        var lines = File.ReadAllLines(path);

        foreach (var (line, number) in lines.Select((l, i) => (l, i + 1)))
        {
            // Rule 1: third-party code runs at a commit, not at a name that can move.
            var uses = UsesLine().Match(line);
            if (uses.Success)
            {
                var reference = uses.Groups["ref"].Value;
                var local = reference.StartsWith("./", StringComparison.Ordinal) || reference.StartsWith("docker://", StringComparison.Ordinal);
                if (!local && !FullSha().IsMatch(reference))
                    violations.Add($"unpinned action at line {number}: {reference}");
            }

            // Rule 4: untrusted event fields never go straight into a script.
            if (UntrustedExpression().IsMatch(line) && IsInsideRunBlock(lines, number - 1))
                violations.Add($"script injection at line {number}: use an env variable instead");
        }

        // Rule 2: the token starts read-only, at the top of the file.
        if (!lines.Any(l => l.StartsWith("permissions:", StringComparison.Ordinal)))
            violations.Add("no top-level permissions block: the GITHUB_TOKEN gets the repository default");

        // Rule 3: privileged triggers never check out the pull request's code.
        var text = string.Join('\n', lines);
        if (text.Contains("pull_request_target", StringComparison.Ordinal)
            && text.Contains("github.event.pull_request.head", StringComparison.Ordinal))
            violations.Add("pull_request_target checks out untrusted pull request code");

        return violations;
    }

    private static bool IsInsideRunBlock(string[] lines, int index)
    {
        var indent = lines[index].Length - lines[index].TrimStart().Length;
        for (var i = index; i >= 0; i--)
        {
            var trimmed = lines[i].TrimStart().TrimStart('-').TrimStart();
            var lineIndent = lines[i].Length - lines[i].TrimStart().Length;
            if (i != index && lineIndent >= indent) continue;
            if (trimmed.StartsWith("run:", StringComparison.Ordinal)) return true;
            if (i != index) return false;
        }
        return false;
    }

    [GeneratedRegex(@"^\s*-?\s*uses:\s*[^@\s]+@(?<ref>\S+)")]
    private static partial Regex UsesLine();

    [GeneratedRegex("^[0-9a-f]{40}$")]
    private static partial Regex FullSha();

    [GeneratedRegex(@"\$\{\{\s*github\.(event\.(pull_request|issue|comment|review|head_commit|commits)|head_ref)")]
    private static partial Regex UntrustedExpression();
}
