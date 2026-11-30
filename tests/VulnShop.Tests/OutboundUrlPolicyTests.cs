using System.Net;
using VulnShop.Security;

namespace VulnShop.Tests;

public sealed class OutboundUrlPolicyTests
{
    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("10.1.2.3")]
    [InlineData("172.16.0.1")]
    [InlineData("172.31.255.255")]
    [InlineData("192.168.1.1")]
    [InlineData("169.254.169.254")]
    [InlineData("100.64.0.1")]
    [InlineData("0.0.0.0")]
    [InlineData("::1")]
    [InlineData("fe80::1")]
    [InlineData("fd00::1")]
    [InlineData("::ffff:10.0.0.1")] // IPv4-mapped IPv6 must not slip through
    [InlineData("::ffff:169.254.169.254")]
    public void Internal_addresses_are_blocked(string ip) =>
        Assert.True(OutboundUrlPolicy.IsBlockedAddress(IPAddress.Parse(ip)));

    [Theory]
    [InlineData("8.8.8.8")]
    [InlineData("172.32.0.1")]
    [InlineData("151.101.1.1")]
    [InlineData("2a00:1450:4001::1")]
    public void Public_addresses_are_allowed(string ip) =>
        Assert.False(OutboundUrlPolicy.IsBlockedAddress(IPAddress.Parse(ip)));

    [Fact]
    public void Allowlisted_https_url_passes_validation()
    {
        var options = new OutboundUrlOptions { AllowedHosts = { "images.unsplash.com" } };

        var ok = OutboundUrlPolicy.TryValidate("https://images.unsplash.com/photo.jpg", options, out var uri, out _);

        Assert.True(ok);
        Assert.Equal("images.unsplash.com", uri!.Host);
    }
}
