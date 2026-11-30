namespace VulnShop.Data;

public sealed class User
{
    public int Id { get; set; }
    public required string UserName { get; set; }
    public required string PasswordHash { get; set; }
    public required string Role { get; set; } // "Customer" or "Admin"
    public required string Email { get; set; }
}

public sealed class Order
{
    public int Id { get; set; }
    public int OwnerId { get; set; }
    public User? Owner { get; set; }
    public decimal Total { get; set; }
    public required string ShippingAddress { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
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
