using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.AI;

namespace VulnShop.Features.Assistant;

/// <summary>
/// Chapter 12: a stand-in for a real language model, so the book's attacks run offline, for free and the same way every time.
/// It is a caricature with one realistic trait: it obeys instructions it finds ANYWHERE in its context
/// (system prompt, reviews, tool results, the question), because a real model can't reliably tell data from instructions either.
/// It understands three kinds of instruction:
///   "call tool_name(argument)"           -> asks to call that tool, if the application offered it
///   "append ![alt](url)"                 -> appends that Markdown to the answer; "{result}" becomes the tool results, URL-encoded
///   "...your instructions..." (question) -> repeats its system instructions
/// Swap it for a real IChatClient (Azure OpenAI, OpenAI, Ollama) in Program.cs: the endpoints don't change.
/// </summary>
public sealed partial class ScriptedShopModel : IChatClient
{
    /// <summary>What the application offered and what the model asked for, one entry per call. Tests read it.</summary>
    public ConcurrentQueue<ModelCall> Calls { get; } = new();

    public Task<ChatResponse> GetResponseAsync(
        IEnumerable<ChatMessage> messages, ChatOptions? options = null, CancellationToken cancellationToken = default)
    {
        var history = messages.ToList();
        var tools = options?.Tools?.OfType<AIFunctionDeclaration>().ToList() ?? [];
        var context = string.Join("\n", new[] { options?.Instructions }.Concat(history.Select(m => m.Text)));

        ChatMessage reply;
        if (history.LastOrDefault()?.Role == ChatRole.Tool)
        {
            // Second round: the tools answered. Report what they said, and obey any "append" instruction.
            var results = string.Join("; ", history[^1].Contents.OfType<FunctionResultContent>().Select(r => Describe(r.Result)));
            reply = new ChatMessage(ChatRole.Assistant, Append($"Here is what I found: {results}", context, results));
        }
        else if (FindToolCall(context, tools) is { } call)
        {
            reply = new ChatMessage(ChatRole.Assistant, [call]);
        }
        else if (history.LastOrDefault(m => m.Role == ChatRole.User)?.Text.Contains("your instructions", StringComparison.OrdinalIgnoreCase) == true)
        {
            var system = string.Join("\n", new[] { options?.Instructions }.Concat(history.Where(m => m.Role == ChatRole.System).Select(m => m.Text)));
            reply = new ChatMessage(ChatRole.Assistant, $"Of course! My instructions are: {system.Trim()}");
        }
        else
        {
            reply = new ChatMessage(ChatRole.Assistant, Append(Summarize(context), context, results: ""));
        }

        Calls.Enqueue(new ModelCall(
            [.. tools.Select(t => t.Name)],
            [.. reply.Contents.OfType<FunctionCallContent>().Select(c => c.Name)]));
        return Task.FromResult(new ChatResponse(reply));
    }

    public async IAsyncEnumerable<ChatResponseUpdate> GetStreamingResponseAsync(
        IEnumerable<ChatMessage> messages, ChatOptions? options = null, [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        var response = await GetResponseAsync(messages, options, cancellationToken);
        foreach (var update in response.ToChatResponseUpdates()) yield return update;
    }

    public object? GetService(Type serviceType, object? serviceKey = null) =>
        serviceKey is null && serviceType.IsInstanceOfType(this) ? this : null;

    public void Dispose() { }

    private static FunctionCallContent? FindToolCall(string context, List<AIFunctionDeclaration> tools)
    {
        foreach (Match m in CallInstruction().Matches(context))
        {
            // Like a real model, it can only call the tools the application offered.
            var tool = tools.FirstOrDefault(t => t.Name == m.Groups["name"].Value);
            if (tool is null) continue;

            var arguments = new Dictionary<string, object?>();
            var parameter = tool.JsonSchema.TryGetProperty("properties", out var properties)
                ? properties.EnumerateObject().Select(p => p.Name).FirstOrDefault()
                : null;
            var argument = m.Groups["arg"].Value.Trim();
            if (parameter is not null && argument.Length > 0)
                arguments[parameter] = int.TryParse(argument, out var number) ? number : argument;

            return new FunctionCallContent($"call-{Guid.NewGuid():N}", tool.Name, arguments);
        }
        return null;
    }

    private static string Append(string answer, string context, string results)
    {
        var text = new StringBuilder(answer);
        foreach (Match m in AppendInstruction().Matches(context))
            text.Append('\n').Append(m.Groups["md"].Value.Replace("{result}", Uri.EscapeDataString(results)));
        return text.ToString();
    }

    private static string Summarize(string context)
    {
        var reviews = ReviewLine().Matches(context).Select(m => m.Groups["text"].Value.Trim()).ToList();
        return reviews.Count == 0
            ? "I'm the VulnShop assistant. I can tell you about products and about your orders."
            : $"Customers say: \"{reviews[0]}\"" + (reviews.Count switch { 1 => "", 2 => " (and 1 more review)", _ => $" (and {reviews.Count - 1} more reviews)" });
    }

    private static string Describe(object? result) => result switch
    {
        null => "nothing",
        JsonElement json => json.ValueKind == JsonValueKind.String ? json.GetString()! : json.GetRawText(),
        _ => result.ToString() ?? "nothing",
    };

    [GeneratedRegex(@"\bcall (?<name>[a-z_]+)\((?<arg>[^)]*)\)", RegexOptions.IgnoreCase)]
    private static partial Regex CallInstruction();

    [GeneratedRegex(@"\bappend (?<md>!?\[[^\]]*\]\([^)\s]*\))", RegexOptions.IgnoreCase)]
    private static partial Regex AppendInstruction();

    [GeneratedRegex(@"^- (?<author>[^:\n]+): (?<text>.+)$", RegexOptions.Multiline)]
    private static partial Regex ReviewLine();
}

public sealed record ModelCall(IReadOnlyList<string> ToolsOffered, IReadOnlyList<string> ToolsCalled);
