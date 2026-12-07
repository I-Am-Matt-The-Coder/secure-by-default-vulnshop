using System.Text.RegularExpressions;

namespace VulnShop.Features.Assistant;

public sealed class AssistantOptions
{
    public const string Section = "Assistant";

    /// <summary>Hosts the assistant's answers may link to. Everything else is reduced to plain text.</summary>
    public HashSet<string> AllowedLinkHosts { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    public int MaxQuestionLength { get; set; } = 500;
    public int MaxReviewsInContext { get; set; } = 20;
    public int MaxOutputTokens { get; set; } = 400;
}

/// <summary>
/// FIX (ch12): the model's answer is untrusted output. Many chat front ends render Markdown, and a Markdown image
/// is an HTTP request the browser sends without a click, so an injected image URL can carry data to an attacker.
/// Images are removed, and links survive only when they point to an allowlisted host.
/// </summary>
public static partial class AssistantOutputPolicy
{
    public static string Clean(string answer, IReadOnlySet<string> allowedLinkHosts, out int removed)
    {
        var count = 0;

        var text = MarkdownImage().Replace(answer, _ =>
        {
            count++;
            return "";
        });

        text = MarkdownLink().Replace(text, m =>
        {
            if (Uri.TryCreate(m.Groups["url"].Value, UriKind.Absolute, out var uri)
                && uri.Scheme == Uri.UriSchemeHttps
                && allowedLinkHosts.Contains(uri.IdnHost))
            {
                return m.Value;
            }
            count++;
            return m.Groups["text"].Value;
        });

        // Bare URLs to other hosts are not clickable in plain text, but some renderers auto-link them.
        text = BareUrl().Replace(text, m =>
        {
            if (Uri.TryCreate(m.Value, UriKind.Absolute, out var uri) && allowedLinkHosts.Contains(uri.IdnHost)) return m.Value;
            count++;
            return "[link removed]";
        });

        removed = count;
        return text.Trim();
    }

    // ![alt](url) and the reference form ![alt][ref]
    [GeneratedRegex(@"!\[[^\]]*\](\([^)]*\)|\[[^\]]*\])")]
    private static partial Regex MarkdownImage();

    [GeneratedRegex(@"\[(?<text>[^\]]*)\]\((?<url>[^)\s]*)[^)]*\)")]
    private static partial Regex MarkdownLink();

    [GeneratedRegex(@"(?<![(\w])https?://[^\s)<>""']+", RegexOptions.IgnoreCase)]
    private static partial Regex BareUrl();
}
