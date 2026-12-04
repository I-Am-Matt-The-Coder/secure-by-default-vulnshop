using System.Diagnostics.Metrics;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.Metrics.Testing;
using Microsoft.Extensions.Logging.Testing;
using VulnShop.Data;
using VulnShop.Security;

namespace VulnShop.Tests;

// Chapter 10: security logging and alerting failures.
// Every test gets its own factory: logins, lockouts and role changes would leak into each other otherwise.
// Seed data: alice = user 1, bob = user 2 (both Customer), admin = user 3.
public sealed class Ch10LoggingAlertingTests
{
    private static IReadOnlyList<FakeLogRecord> Logs(VulnShopFactory factory) => factory.Logs.GetSnapshot();

    /// <summary>Everything a log sink received: the formatted message plus every structured value.</summary>
    private static string Everything(FakeLogRecord record) =>
        record.Message + " | " + string.Join(" | ", record.StructuredState?.Select(kv => $"{kv.Key}={kv.Value}") ?? []);

    private static async Task<HttpResponseMessage> Login(HttpClient client, string url, string userName, string password) =>
        await client.PostAsJsonAsync(url, new { userName, password });

    // ---------- secrets and personal data in logs (CWE-532) ----------

    [Fact]
    public async Task Vulnerable_login_writes_the_password_and_the_token_to_the_log()
    {
        using var factory = new VulnShopFactory();
        var client = factory.CreateClient();

        var response = await Login(client, "/vulnerable/ch10/auth/token", "alice", "alice-password");
        var token = (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("access_token").GetString()!;

        var everything = string.Join("\n", Logs(factory).Select(Everything));
        Assert.Contains("alice-password", everything);
        Assert.Contains(token, everything);
        Assert.Contains("alice@vulnshop.test", everything);
    }

    [Fact]
    public async Task Fixed_login_never_logs_the_password_the_token_or_the_user_name()
    {
        using var factory = new VulnShopFactory();
        var client = factory.CreateClient();

        await Login(client, "/auth/token", "alice", "wrong-password");
        var response = await Login(client, "/auth/token", "alice", "alice-password");
        var token = (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("access_token").GetString()!;

        var records = Logs(factory);
        Assert.Contains(records, r => r.Id.Id == 1001); // the failure was logged...
        Assert.Contains(records, r => r.Id.Id == 1000); // ...and so was the success
        var everything = string.Join("\n", records.Select(Everything));
        Assert.DoesNotContain("wrong-password", everything);
        Assert.DoesNotContain("alice-password", everything);
        Assert.DoesNotContain(token, everything);
        Assert.DoesNotContain("alice", everything);
    }

    [Fact]
    public async Task Fixed_failed_logins_for_one_account_share_one_pseudonym()
    {
        using var factory = new VulnShopFactory();
        var client = factory.CreateClient();

        await Login(client, "/auth/token", "alice", "guess-1");
        await Login(client, "/auth/token", "alice", "guess-2");
        await Login(client, "/auth/token", "bob", "guess-3");

        var names = Logs(factory).Where(r => r.Id.Id == 1001)
            .Select(r => r.GetStructuredStateValue("UserName")).ToList();
        Assert.Equal(3, names.Count);
        Assert.Equal(names[0], names[1]);    // same account, same value: the alert can still count per account
        Assert.NotEqual(names[0], names[2]); // different account, different value
        Assert.DoesNotContain(names, n => n is "alice" or "bob" or "" or null);
    }

    [Fact]
    public async Task Fixed_blocked_image_import_logs_the_host_but_not_the_credentials_in_the_url()
    {
        using var factory = new VulnShopFactory();
        var alice = await factory.ClientFor("alice");

        var response = await alice.PostAsJsonAsync("/api/products/import-image",
            new { url = "http://deploy:SuperSecret123@169.254.169.254/latest/meta-data/" });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var blocked = Assert.Single(Logs(factory), r => r.Id.Id == 1201);
        Assert.Equal("169.254.169.254", blocked.GetStructuredStateValue("Host"));
        Assert.DoesNotContain(Logs(factory), r => Everything(r).Contains("SuperSecret123"));
    }

    // ---------- log injection (CWE-117) ----------

    private const string ForgedUserName = "nobody\ninfo: VulnShop.Auth[0] Login succeeded for admin";

    [Fact]
    public async Task Vulnerable_login_lets_a_user_name_forge_a_log_line()
    {
        using var factory = new VulnShopFactory();

        await Login(factory.CreateClient(), "/vulnerable/ch10/auth/token", ForgedUserName, "x");

        // The attacker's text became part of the message template itself, line break included.
        Assert.Contains(Logs(factory), r =>
            r.GetStructuredStateValue("{OriginalFormat}") is { } template &&
            template.Contains("\ninfo: VulnShop.Auth[0] Login succeeded for admin"));
    }

    [Fact]
    public async Task Fixed_login_keeps_the_template_constant_and_the_forged_text_out_of_the_log()
    {
        using var factory = new VulnShopFactory();

        await Login(factory.CreateClient(), "/auth/token", ForgedUserName, "x");

        var failed = Assert.Single(Logs(factory), r => r.Id.Id == 1001);
        Assert.Equal("Login failed for {UserName}: {Reason}", failed.GetStructuredStateValue("{OriginalFormat}"));
        Assert.Equal("unknown user", failed.GetStructuredStateValue("Reason"));
        Assert.DoesNotContain(Logs(factory), r => Everything(r).Contains("Login succeeded for admin"));
    }

    // ---------- security events and alerting (CWE-778) ----------

    [Fact]
    public async Task Fixed_lockout_is_logged_as_its_own_event()
    {
        using var factory = new VulnShopFactory();
        var client = factory.CreateClient();

        for (var i = 0; i < LoginProtection.MaxFailedAccessAttempts; i++)
            await Login(client, "/auth/token", "bob", $"guess-{i}");

        Assert.Equal(LoginProtection.MaxFailedAccessAttempts, Logs(factory).Count(r => r.Id.Id == 1001));
        Assert.Single(Logs(factory), r => r.Id.Id == 1002);
    }

    [Fact]
    public async Task Fixed_forbidden_admin_call_is_logged_as_access_denied()
    {
        using var factory = new VulnShopFactory();
        var bob = await factory.ClientFor("bob");

        var response = await bob.GetAsync("/api/admin/users");

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        var denied = Assert.Single(Logs(factory), r => r.Id.Id == 1101);
        Assert.Equal("2", denied.GetStructuredStateValue("UserId"));
        Assert.Equal("/api/admin/users", denied.GetStructuredStateValue("Path"));
    }

    [Fact]
    public async Task Fixed_security_events_feed_a_counter_an_alert_can_watch()
    {
        using var factory = new VulnShopFactory();
        var client = factory.CreateClient(); // starts the app, so the meter factory exists
        using var counter = new MetricCollector<long>(
            factory.Services.GetRequiredService<IMeterFactory>(), SecurityEvents.MeterName, SecurityEvents.CounterName);

        for (var i = 0; i < 3; i++)
            await Login(client, "/auth/token", "alice", $"guess-{i}");

        var failures = counter.GetMeasurementSnapshot()
            .Where(m => m.Tags.TryGetValue("event.name", out var name) && (string?)name == "login.failed");
        Assert.Equal(3, failures.Sum(m => m.Value));
    }

    [Fact]
    public async Task Fixed_webhook_without_a_secret_raises_a_critical_event()
    {
        using var factory = new NoWebhookSecretFactory();

        var response = await factory.CreateClient().PostAsync("/api/webhooks/payments", new StringContent("{}"));

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        var missing = Assert.Single(Logs(factory), r => r.Id.Id == 1302);
        Assert.Equal(Microsoft.Extensions.Logging.LogLevel.Critical, missing.Level);
    }

    private sealed class NoWebhookSecretFactory : VulnShopFactory
    {
        protected override IReadOnlyDictionary<string, string> Settings =>
            new Dictionary<string, string> { [VulnShop.Features.Payments.PaymentWebhookEndpoints.SecretKey] = "" };
    }

    // ---------- T11: the audit trail (repudiation) ----------

    private static async Task<JsonElement[]> AuditFor(HttpClient admin, string target) =>
        (await admin.GetFromJsonAsync<JsonElement[]>($"/api/admin/audit?target={target}"))!;

    [Fact]
    public async Task Vulnerable_role_change_leaves_no_trace()
    {
        using var factory = new VulnShopFactory();
        var admin = await factory.ClientFor("admin");

        var response = await admin.PostAsJsonAsync("/vulnerable/ch10/admin/users/2/role", new { role = "Admin" });

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Empty(await AuditFor(admin, "user:2"));
        Assert.DoesNotContain(Logs(factory), r => r.Id.Id == 1501);
    }

    [Fact]
    public async Task Fixed_role_change_is_recorded_in_the_audit_trail()
    {
        using var factory = new VulnShopFactory();
        var admin = await factory.ClientFor("admin");

        var response = await admin.PostAsJsonAsync("/api/admin/users/2/role", new { role = "Admin" });

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        var entry = Assert.Single(await AuditFor(admin, "user:2"));
        Assert.Equal(3, entry.GetProperty("actorId").GetInt32());
        Assert.Equal("user.role_changed", entry.GetProperty("action").GetString());
        Assert.Equal("Customer -> Admin", entry.GetProperty("details").GetString());
        Assert.False(string.IsNullOrEmpty(entry.GetProperty("traceId").GetString()));
        Assert.Single(Logs(factory), r => r.Id.Id == 1501);
    }

    [Fact]
    public async Task Fixed_audit_trail_is_admin_only()
    {
        using var factory = new VulnShopFactory();
        var bob = await factory.ClientFor("bob");

        Assert.Equal(HttpStatusCode.Forbidden, (await bob.GetAsync("/api/admin/audit")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden,
            (await bob.PostAsJsonAsync("/api/admin/users/2/role", new { role = "Admin" })).StatusCode);
    }

    [Fact]
    public async Task Fixed_audit_events_cannot_be_modified_or_deleted()
    {
        using var factory = new VulnShopFactory();
        var admin = await factory.ClientFor("admin");
        await admin.PostAsJsonAsync("/api/admin/users/2/role", new { role = "Admin" });

        using var scope = factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var entry = await db.AuditEvents.SingleAsync();

        entry.Details = "Customer -> Customer";
        await Assert.ThrowsAsync<InvalidOperationException>(() => db.SaveChangesAsync());

        db.ChangeTracker.Clear();
        db.AuditEvents.Remove(await db.AuditEvents.SingleAsync());
        await Assert.ThrowsAsync<InvalidOperationException>(() => db.SaveChangesAsync());
    }
}
