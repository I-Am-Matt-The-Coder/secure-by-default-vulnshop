using VulnShop.Security;

namespace VulnShop.Features.Checkout;

// Chapter 11: checkout asks an external fraud provider about every order.

/// <summary>
/// The provider's answer. FIX (ch11): the zero value is <see cref="Review"/>, not <see cref="Approve"/>,
/// so a decision nobody set (default(FraudDecision), a new enum member, a mapping bug) holds the order.
/// </summary>
public enum FraudDecision
{
    Review = 0,
    Approve = 1,
    Decline = 2,
}

public sealed record FraudCheck(int CustomerId, decimal Total, string ShippingAddress);

public interface IFraudScreening
{
    Task<FraudDecision> ScreenAsync(FraudCheck check, CancellationToken cancellationToken);
}

/// <summary>What the provider's client library throws when the provider refuses a request.</summary>
public sealed class FraudProviderException(string message) : Exception(message);

public sealed class FraudOptions
{
    public const string Section = "Fraud";

    /// <summary>How long checkout waits for the provider before it stops waiting.</summary>
    public int TimeoutMilliseconds { get; set; } = 3000;
}

/// <summary>
/// A stand-in for the fraud provider's sandbox, so VulnShop runs without an account anywhere.
/// It behaves like the real thing in the two ways this chapter needs: it declines a known reshipping address,
/// and it refuses (with an exception, like the provider's client library) a field longer than its own limit.
/// </summary>
public sealed class SimulatedFraudProvider : IFraudScreening
{
    /// <summary>The provider's limit. VulnShop's own validation allows 200 characters: nobody compared the two.</summary>
    public const int MaxAddressLength = 100;

    public const string KnownReshipper = "Parcel Forwarding Hub";

    public Task<FraudDecision> ScreenAsync(FraudCheck check, CancellationToken cancellationToken)
    {
        if (check.ShippingAddress.Length > MaxAddressLength)
            throw new FraudProviderException(
                $"400 Bad Request: shipping_address exceeds {MaxAddressLength} characters.");

        return Task.FromResult(check.ShippingAddress.Contains(KnownReshipper, StringComparison.OrdinalIgnoreCase)
            ? FraudDecision.Decline
            : FraudDecision.Approve);
    }
}

public static class FraudGate
{
    /// <summary>
    /// FIX (ch11): fail closed. The provider gets a time limit, and when it cannot answer (refused request,
    /// network error, timeout) the order is held for a person to review. It is never approved by default.
    /// Only the failures we expect are caught here; a bug in our own code still reaches the exception handler.
    /// </summary>
    public static async Task<FraudDecision> ScreenOrHoldAsync(this IFraudScreening fraud, FraudCheck check,
        TimeSpan timeout, SecurityEvents events, CancellationToken requestAborted)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(requestAborted);
        deadline.CancelAfter(timeout);

        try
        {
            return await fraud.ScreenAsync(check, deadline.Token);
        }
        catch (Exception ex) when (ex is FraudProviderException or HttpRequestException or TimeoutException
            || (ex is OperationCanceledException && !requestAborted.IsCancellationRequested))
        {
            events.FraudScreeningUnavailable(ex.GetType().Name);
            return FraudDecision.Review;
        }
    }
}
