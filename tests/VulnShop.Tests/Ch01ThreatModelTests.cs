using System.Reflection;

namespace VulnShop.Tests;

// "Did we do a good enough job?" as a test: the threat model in docs/threat-model.md
// may only call a threat mitigated if it names a test that exists in this project.
public sealed class Ch01ThreatModelTests
{
    private static readonly string[] Stride =
        ["Spoofing", "Tampering", "Repudiation", "Information disclosure", "Denial of service", "Elevation of privilege"];

    private static readonly string[] Statuses = ["mitigated", "open", "accepted"];

    public sealed record Threat(string Id, string Category, string Status, string Test, string Notes);

    public static TheoryData<string> ThreatIds() => [.. LoadThreats().Select(t => t.Id)];

    [Fact]
    public void Threat_model_lists_threats() =>
        Assert.True(LoadThreats().Count >= 10, "The threat model table looks empty or could not be parsed.");

    [Theory]
    [MemberData(nameof(ThreatIds))]
    public void Every_threat_has_a_known_category_and_status(string id)
    {
        var threat = LoadThreats().Single(t => t.Id == id);

        Assert.Contains(threat.Category, Stride);
        Assert.Contains(threat.Status, Statuses);
    }

    [Theory]
    [MemberData(nameof(ThreatIds))]
    public void Every_mitigated_threat_names_an_existing_test(string id)
    {
        var threat = LoadThreats().Single(t => t.Id == id);
        if (threat.Status != "mitigated") return;

        var parts = threat.Test.Split('.');
        Assert.True(parts.Length == 2, $"{id}: the Test column must be 'ClassName.MethodName', got '{threat.Test}'.");

        var type = typeof(Ch01ThreatModelTests).Assembly.GetTypes().SingleOrDefault(t => t.Name == parts[0]);
        Assert.True(type is not null, $"{id}: test class '{parts[0]}' does not exist.");

        var method = type!.GetMethod(parts[1]);
        Assert.True(method?.GetCustomAttribute<FactAttribute>() is not null,
            $"{id}: '{threat.Test}' is not an xUnit test.");
    }

    [Theory]
    [MemberData(nameof(ThreatIds))]
    public void Every_open_or_accepted_threat_says_who_handles_it(string id)
    {
        var threat = LoadThreats().Single(t => t.Id == id);
        if (threat.Status == "mitigated") return;

        Assert.False(string.IsNullOrWhiteSpace(threat.Notes), $"{id}: open and accepted threats need a note.");
    }

    private static List<Threat> LoadThreats()
    {
        var lines = File.ReadAllLines(Path.Combine(RepositoryRoot(), "docs", "threat-model.md"));
        return lines
            .Where(l => l.StartsWith("| T", StringComparison.Ordinal))
            .Select(l => l.Trim('|').Split('|').Select(c => c.Trim()).ToArray())
            // | ID | STRIDE | Element | Threat | Mitigation | Status | Test | Notes |
            .Select(c => new Threat(c[0], c[1], c[5], c[6], c[7]))
            .ToList();
    }

    private static string RepositoryRoot()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            if (File.Exists(Path.Combine(dir.FullName, "VulnShop.slnx"))) return dir.FullName;
        }
        throw new InvalidOperationException("Could not find the repository root (VulnShop.slnx).");
    }
}
