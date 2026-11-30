using System.Diagnostics;
using System.IO.Compression;
using System.Text.Json;
using System.Xml.Linq;

namespace VulnShop.Tests;

// Chapter 4: software supply chain.
// Two kinds of tests:
// 1. A real restore against two local folder feeds ("internal" and "public") that shows
//    dependency confusion with the vulnerable nuget.config and its absence with the fixed one.
// 2. Policy tests that keep the repository's own NuGet settings from quietly regressing.
public sealed class Ch04SupplyChainTests
{
    private const string InternalVersion = "1.2.0";
    private const string AttackerVersion = "1.99.0";

    [Fact]
    public async Task Vulnerable_config_restores_the_attackers_package()
    {
        var resolved = await RestoreConsumerAsync("vulnerable");

        // The attack works: the higher version on the public feed wins.
        Assert.Equal(AttackerVersion, resolved);
    }

    [Fact]
    public async Task Fixed_config_restores_the_internal_package()
    {
        var resolved = await RestoreConsumerAsync("fixed");

        Assert.Equal(InternalVersion, resolved);
    }

    [Fact]
    public void Vulnerable_sample_config_breaks_the_source_policy()
    {
        var violations = SupplyChainPolicy.CheckNuGetConfig(SamplePath("vulnerable", "nuget.config"));

        Assert.Contains(violations, v => v.Contains("packageSourceMapping", StringComparison.Ordinal));
    }

    [Fact]
    public void Fixed_sample_config_passes_the_source_policy() =>
        Assert.Empty(SupplyChainPolicy.CheckNuGetConfig(SamplePath("fixed", "nuget.config")));

    [Fact]
    public void Repository_nuget_config_passes_the_source_policy() =>
        Assert.Empty(SupplyChainPolicy.CheckNuGetConfig(Path.Combine(RepositoryRoot(), "nuget.config")));

    [Fact]
    public void Repository_build_fails_on_high_and_critical_advisories()
    {
        var props = SupplyChainPolicy.ReadProperties(Path.Combine(RepositoryRoot(), "Directory.Build.props"));

        Assert.NotEqual("false", props.GetValueOrDefault("NuGetAudit"), StringComparer.OrdinalIgnoreCase);
        Assert.Equal("all", props.GetValueOrDefault("NuGetAuditMode"));
        var errors = props.GetValueOrDefault("WarningsAsErrors") ?? "";
        Assert.Contains("NU1903", errors, StringComparison.Ordinal);
        Assert.Contains("NU1904", errors, StringComparison.Ordinal);
    }

    [Fact]
    public void Every_application_project_has_a_committed_lock_file()
    {
        var root = RepositoryRoot();
        var props = SupplyChainPolicy.ReadProperties(Path.Combine(root, "Directory.Build.props"));
        Assert.Equal("true", props.GetValueOrDefault("RestorePackagesWithLockFile"));

        var projects = Directory.GetFiles(Path.Combine(root, "src"), "*.csproj", SearchOption.AllDirectories)
            .Concat(Directory.GetFiles(Path.Combine(root, "tests"), "*.csproj", SearchOption.AllDirectories));

        foreach (var project in projects)
        {
            var lockFile = Path.Combine(Path.GetDirectoryName(project)!, "packages.lock.json");
            Assert.True(File.Exists(lockFile), $"{Path.GetFileName(project)} has no packages.lock.json.");
        }
    }

    // --- helpers ---------------------------------------------------------------------------

    private static async Task<string> RestoreConsumerAsync(string configFolder)
    {
        var work = Directory.CreateTempSubdirectory("ch04-");
        try
        {
            // The real package on the internal feed, the attacker's package on the public one.
            WritePackage(Path.Combine(work.FullName, "feeds", "internal"), "Contoso.Pricing", InternalVersion);
            WritePackage(Path.Combine(work.FullName, "feeds", "public"), "Contoso.Pricing", AttackerVersion);

            File.Copy(SamplePath("Consumer", "Consumer.csproj"), Path.Combine(work.FullName, "Consumer.csproj"));
            File.Copy(SamplePath(configFolder, "nuget.config"), Path.Combine(work.FullName, "nuget.config"));

            var dotnet = Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet";
            var start = new ProcessStartInfo(dotnet, "restore --nologo")
            {
                WorkingDirectory = work.FullName,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            // A fresh global packages folder, like a clean CI agent: no cached package can hide the result.
            start.Environment["NUGET_PACKAGES"] = Path.Combine(work.FullName, "global-packages");

            using var process = Process.Start(start)!;
            var output = await process.StandardOutput.ReadToEndAsync();
            await process.WaitForExitAsync();
            Assert.True(process.ExitCode == 0, $"dotnet restore failed:\n{output}");

            using var assets = JsonDocument.Parse(
                await File.ReadAllTextAsync(Path.Combine(work.FullName, "obj", "project.assets.json")));
            var library = assets.RootElement.GetProperty("libraries").EnumerateObject()
                .Single(l => l.Name.StartsWith("Contoso.Pricing/", StringComparison.Ordinal));
            return library.Name["Contoso.Pricing/".Length..];
        }
        finally
        {
            work.Delete(recursive: true);
        }
    }

    // A .nupkg is a zip with a .nuspec at its root; that is all restore needs.
    private static void WritePackage(string feed, string id, string version)
    {
        Directory.CreateDirectory(feed);
        using var zip = ZipFile.Open(Path.Combine(feed, $"{id}.{version}.nupkg"), ZipArchiveMode.Create);
        using var writer = new StreamWriter(zip.CreateEntry($"{id}.nuspec").Open());
        writer.Write($"""
            <?xml version="1.0"?>
            <package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">
              <metadata><id>{id}</id><version>{version}</version><authors>demo</authors><description>demo</description></metadata>
            </package>
            """);
    }

    private static string SamplePath(params string[] parts) =>
        Path.Combine([RepositoryRoot(), "samples", "ch04-supply-chain", .. parts]);

    private static string RepositoryRoot()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            if (File.Exists(Path.Combine(dir.FullName, "VulnShop.slnx"))) return dir.FullName;
        }
        throw new InvalidOperationException("Could not find the repository root (VulnShop.slnx).");
    }
}

// The rules from chapter 4, as code. Returns human-readable violations; empty means compliant.
public static class SupplyChainPolicy
{
    public static IReadOnlyList<string> CheckNuGetConfig(string path)
    {
        var violations = new List<string>();
        var config = XDocument.Load(path).Root!;

        var sources = config.Element("packageSources");
        if (sources is null)
        {
            return ["No <packageSources>: the machine-wide feeds decide where packages come from."];
        }

        if (sources.Elements().FirstOrDefault()?.Name.LocalName != "clear")
        {
            violations.Add("<packageSources> must start with <clear /> so machine-wide feeds are ignored.");
        }

        var keys = sources.Elements("add").Select(a => (string?)a.Attribute("key")).OfType<string>().ToList();
        foreach (var url in sources.Elements("add").Select(a => (string?)a.Attribute("value")).OfType<string>())
        {
            if (url.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
            {
                violations.Add($"Source '{url}' uses plain HTTP.");
            }
        }

        var mapping = config.Element("packageSourceMapping");
        if (mapping is null)
        {
            violations.Add("No <packageSourceMapping>: any package id can be restored from any source.");
            return violations;
        }

        var mapped = mapping.Elements("packageSource").Select(s => (string?)s.Attribute("key")).ToHashSet();
        foreach (var key in keys.Where(k => !mapped.Contains(k)))
        {
            violations.Add($"Source '{key}' has no entry in <packageSourceMapping>.");
        }

        // Exactly one source may own the catch-all "*"; two would bring the confusion back.
        var catchAll = mapping.Elements("packageSource")
            .Count(s => s.Elements("package").Any(p => (string?)p.Attribute("pattern") == "*"));
        if (keys.Count > 1 && catchAll > 1)
        {
            violations.Add("More than one source maps the '*' pattern.");
        }

        return violations;
    }

    public static Dictionary<string, string> ReadProperties(string path) =>
        XDocument.Load(path).Descendants("PropertyGroup").Elements()
            .GroupBy(e => e.Name.LocalName)
            .ToDictionary(g => g.Key, g => g.Last().Value.Trim());
}
