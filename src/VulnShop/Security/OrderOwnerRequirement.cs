using Microsoft.AspNetCore.Authorization;
using VulnShop.Auth;
using VulnShop.Data;

namespace VulnShop.Security;

// FIX (ch02): resource-based authorization. The decision needs the order itself,
// so it cannot be expressed as a plain [Authorize(Roles = ...)] attribute.
public sealed class OrderOwnerRequirement : IAuthorizationRequirement;

public sealed class OrderOwnerHandler : AuthorizationHandler<OrderOwnerRequirement, Order>
{
    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context, OrderOwnerRequirement requirement, Order order)
    {
        if (context.User.IsInRole("Admin") || order.OwnerId == context.User.UserId())
        {
            context.Succeed(requirement);
        }
        return Task.CompletedTask;
    }
}

public static class Policies
{
    public const string AdminOnly = nameof(AdminOnly);
    public const string OrderOwner = nameof(OrderOwner);
}
