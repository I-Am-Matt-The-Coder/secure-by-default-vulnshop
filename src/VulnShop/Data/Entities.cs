namespace VulnShop.Data;

public sealed class User
{
    public int Id { get; set; }
    public required string UserName { get; set; }
    public required string PasswordHash { get; set; }
    public required string Role { get; set; } // "Customer" or "Admin"
    public required string Email { get; set; }

    // FIX (ch08): the same two fields ASP.NET Core Identity keeps for lockout.
    public int AccessFailedCount { get; set; }
    public DateTimeOffset? LockoutEnd { get; set; }

    // Chapter 11: refunds of cancelled orders become store credit.
    public decimal StoreCredit { get; set; }
}

public sealed class Order
{
    public int Id { get; set; }
    public int OwnerId { get; set; }
    public User? Owner { get; set; }
    public decimal Total { get; set; }
    public required string ShippingAddress { get; set; }
    public DateTimeOffset CreatedAt { get; set; }

    // Chapter 9: set when the payment provider's webhook says the order was paid.
    public DateTimeOffset? PaidAt { get; set; }

    // Chapter 11: the order's life after checkout.
    public bool OnHold { get; set; }                 // waiting for a manual fraud review
    public DateTimeOffset? ShippedAt { get; set; }   // set by the warehouse
    public DateTimeOffset? CancelledAt { get; set; }
}

public sealed class Product
{
    public int Id { get; set; }
    public required string Name { get; set; }
    public decimal Price { get; set; }
}

public sealed class Review
{
    public int Id { get; set; }
    public int ProductId { get; set; }
    public required string Author { get; set; }
    public required string Text { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
}

// Chapter 7: discount coupons. Every coupon is once per customer; some are assigned to one customer only.
public sealed class Coupon
{
    public int Id { get; set; }
    public required string Code { get; set; }
    public int PercentOff { get; set; } // 1-100
    public int? AssignedToUserId { get; set; } // null = any customer may use it
}

public sealed class CouponRedemption
{
    public int Id { get; set; }
    public int CouponId { get; set; }
    public int UserId { get; set; }
    public int OrderId { get; set; }
    public Order? Order { get; set; }
}

// Chapter 9: every payment webhook event we have processed, so a replayed delivery is processed only once.
public sealed class ProcessedWebhookEvent
{
    public int Id { get; set; }
    public required string EventId { get; set; }
    public DateTimeOffset ReceivedAt { get; set; }
}

// FIX (ch10): the security audit trail. One row per privileged action: who, what, to what, when,
// and the trace id that links it to the request's logs. Rows are only ever added (see AppDbContext).
public sealed class AuditEvent
{
    public long Id { get; set; }
    public DateTimeOffset OccurredAt { get; set; }
    public int ActorId { get; set; }
    public required string Action { get; set; }   // e.g. "user.role_changed"
    public required string Target { get; set; }   // e.g. "user:2"
    public required string Details { get; set; }  // e.g. "Customer -> Admin"
    public string? TraceId { get; set; }
}

// Chapter 13: the customer's address book (shipped after the rest of the book, before the pentest).
public sealed class Address
{
    public int Id { get; set; }
    public int OwnerId { get; set; }
    public required string Label { get; set; }        // "Home", "Office"
    public required string Recipient { get; set; }
    public required string Line1 { get; set; }
    public required string City { get; set; }
    public required string PostalCode { get; set; }
    public required string Country { get; set; }      // ISO 3166 alpha-2
    public string? Phone { get; set; }

    // Set by the courier's address check, never by the customer.
    public bool IsVerified { get; set; }

    // Internal: written by customer service for the courier ("gate code 4821, dog is friendly").
    public string? CourierNotes { get; set; }
}
