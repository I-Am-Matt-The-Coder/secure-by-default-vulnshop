using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace VulnShop.Data;

public sealed class AppDbContext(DbContextOptions<AppDbContext> options) : DbContext(options)
{
    public DbSet<User> Users => Set<User>();
    public DbSet<Order> Orders => Set<Order>();
    public DbSet<Product> Products => Set<Product>();
    public DbSet<Review> Reviews => Set<Review>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<User>().HasIndex(u => u.UserName).IsUnique();
        // SQLite has no native decimal type; store as double for the demo.
        modelBuilder.Entity<Order>().Property(o => o.Total).HasConversion<double>();
        modelBuilder.Entity<Product>().Property(p => p.Price).HasConversion<double>();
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
            new Order { OwnerId = alice.Id, Total = 49.90m, ShippingAddress = "Via Roma 1, Milano", CreatedAt = now.AddDays(-3) },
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
    }
}
