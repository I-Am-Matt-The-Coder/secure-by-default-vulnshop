using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace VulnShop.Data;

public sealed class AppDbContext(DbContextOptions<AppDbContext> options) : DbContext(options)
{
    public DbSet<User> Users => Set<User>();
    public DbSet<Order> Orders => Set<Order>();
    public DbSet<Product> Products => Set<Product>();
    public DbSet<Review> Reviews => Set<Review>();
    public DbSet<Coupon> Coupons => Set<Coupon>();
    public DbSet<CouponRedemption> CouponRedemptions => Set<CouponRedemption>();
    public DbSet<ProcessedWebhookEvent> ProcessedWebhookEvents => Set<ProcessedWebhookEvent>();
    public DbSet<AuditEvent> AuditEvents => Set<AuditEvent>();
    public DbSet<Address> Addresses => Set<Address>();

    // FIX (ch10): the audit trail is append-only, at least as far as this application is concerned.
    // In production the database account should also lack UPDATE and DELETE on that table (section 10.4).
    public override int SaveChanges(bool acceptAllChangesOnSuccess)
    {
        RejectAuditChanges();
        return base.SaveChanges(acceptAllChangesOnSuccess);
    }

    public override Task<int> SaveChangesAsync(bool acceptAllChangesOnSuccess, CancellationToken cancellationToken = default)
    {
        RejectAuditChanges();
        return base.SaveChangesAsync(acceptAllChangesOnSuccess, cancellationToken);
    }

    private void RejectAuditChanges()
    {
        if (ChangeTracker.Entries<AuditEvent>().Any(e => e.State is EntityState.Modified or EntityState.Deleted))
            throw new InvalidOperationException("Audit events are append-only: they cannot be modified or deleted.");
    }

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<User>().HasIndex(u => u.UserName).IsUnique();
        // SQLite has no native decimal type; store as double for the demo.
        modelBuilder.Entity<Order>().Property(o => o.Total).HasConversion<double>();
        modelBuilder.Entity<Product>().Property(p => p.Price).HasConversion<double>();
        modelBuilder.Entity<User>().Property(u => u.StoreCredit).HasConversion<double>();

        modelBuilder.Entity<Coupon>().HasIndex(c => c.Code).IsUnique();
        // FIX (ch07): "once per customer" is a business rule, so the database enforces it.
        // Two concurrent checkouts with the same coupon cannot both insert this row.
        modelBuilder.Entity<CouponRedemption>().HasIndex(r => new { r.CouponId, r.UserId }).IsUnique();

        // FIX (ch09): a payment event id is processed once, even when two deliveries arrive at the same time.
        modelBuilder.Entity<ProcessedWebhookEvent>().HasIndex(e => e.EventId).IsUnique();

        // Chapter 10: SQLite cannot order by DateTimeOffset, so the audit query orders by Id (insertion order).
        modelBuilder.Entity<AuditEvent>().HasIndex(e => e.Target);
    }

    public static void Seed(AppDbContext db)
    {
        if (db.Users.Any()) return;

        var hasher = new PasswordHasher<User>();
        User Create(string name, string role, string password)
        {
            var user = new User { UserName = name, Role = role, Email = $"{name}@vulnshop.test", PasswordHash = "" };
            user.PasswordHash = hasher.HashPassword(user, password);
            return user;
        }

        var alice = Create("alice", "Customer", "alice-password");
        var bob = Create("bob", "Customer", "bob-password");
        var admin = Create("admin", "Admin", "admin-password");
        db.Users.AddRange(alice, bob, admin);
        db.SaveChanges();

        var now = DateTimeOffset.UtcNow;
        db.Orders.AddRange(
            // Chapter 11: order 1 has already left the warehouse; order 2 has not.
            new Order { OwnerId = alice.Id, Total = 49.90m, ShippingAddress = "Via Roma 1, Milano", CreatedAt = now.AddDays(-3), ShippedAt = now.AddDays(-2) },
            new Order { OwnerId = alice.Id, Total = 120.00m, ShippingAddress = "Via Roma 1, Milano", CreatedAt = now.AddDays(-1) },
            new Order { OwnerId = bob.Id, Total = 15.50m, ShippingAddress = "Corso Italia 9, Torino", CreatedAt = now });
        db.SaveChanges();

        // Catalog used by the checkout in chapter 1. Ids: 1, 2, 3.
        db.Products.AddRange(
            new Product { Name = "Mechanical keyboard", Price = 89.00m },
            new Product { Name = "USB-C cable", Price = 9.90m },
            new Product { Name = "Developer mug", Price = 12.50m });
        db.SaveChanges();

        // Product reviews used in chapter 6.
        db.Reviews.Add(new Review { ProductId = 3, Author = "bob", Text = "Holds a whole sprint of coffee.", CreatedAt = now });
        db.SaveChanges();

        // Coupons used in chapter 7: one welcome coupon for everybody, one personal coupon sent to bob by email.
        db.Coupons.AddRange(
            new Coupon { Code = "WELCOME10", PercentOff = 10 },
            new Coupon { Code = "VIP-4821", PercentOff = 50, AssignedToUserId = bob.Id });
        db.SaveChanges();

        // Address book used in chapter 13. Ids: 1 (alice), 2 (bob).
        db.Addresses.AddRange(
            new Address { OwnerId = alice.Id, Label = "Home", Recipient = "Alice", Line1 = "Via Roma 1", City = "Milano", PostalCode = "20121", Country = "IT", IsVerified = true },
            new Address
            {
                OwnerId = bob.Id, Label = "Home", Recipient = "Bob", Line1 = "Corso Italia 9", City = "Torino", PostalCode = "10128",
                Country = "IT", Phone = "+39 011 0000000", IsVerified = true, CourierNotes = "Gate code 4821. Leave with the concierge.",
            });
        db.SaveChanges();
    }
}
