using Microsoft.AspNetCore.Diagnostics;

namespace VulnShop.Security;

/// <summary>
/// FIX (ch11): the global backstop for the exceptions nobody planned for. It runs inside UseExceptionHandler
/// (outside Development), before the default ProblemDetails writer from chapter 3.
/// </summary>
public sealed class ExceptionEvents(SecurityEvents events) : IExceptionHandler
{
    public ValueTask<bool> TryHandleAsync(HttpContext httpContext, Exception exception, CancellationToken cancellationToken)
    {
        // The client went away (closed the tab, hit a timeout). Nobody is waiting for the answer and nobody should be paged.
        // Returning true also tells .NET 10 not to log it as an unhandled error.
        if (exception is OperationCanceledException && httpContext.RequestAborted.IsCancellationRequested)
        {
            httpContext.Response.StatusCode = StatusCodes.Status499ClientClosedRequest;
            return ValueTask.FromResult(true);
        }

        // Everything else is a bug or an attack, and a burst of them is worth an alert (chapter 10's counter).
        events.UnhandledException(exception.GetType().FullName ?? exception.GetType().Name,
            httpContext.Request.Method, httpContext.Request.Path);

        // false: let the default handler log the full exception and write the generic 500 with a trace id.
        return ValueTask.FromResult(false);
    }
}
