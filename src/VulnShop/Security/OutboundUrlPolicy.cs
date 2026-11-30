using System.Net;
using System.Net.Sockets;

namespace VulnShop.Security;

// FIX (ch02): SSRF defenses for server-side fetches of user-supplied URLs.
public sealed class OutboundUrlOptions
{
    public HashSet<string> AllowedHosts { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public long MaxResponseBytes { get; set; } = 2 * 1024 * 1024;
}

public static class OutboundUrlPolicy
{
    /// <summary>First line of defense: scheme, port and host allowlist, checked before any network I/O.</summary>
    public static bool TryValidate(string? rawUrl, OutboundUrlOptions options, out Uri? uri, out string? error)
    {
        uri = null;
        if (!Uri.TryCreate(rawUrl, UriKind.Absolute, out var parsed))
        {
            error = "The URL is not a valid absolute URL.";
            return false;
        }
        if (parsed.Scheme != Uri.UriSchemeHttps)
        {
            error = "Only https URLs are allowed.";
            return false;
        }
        if (!parsed.IsDefaultPort)
        {
            error = "Non-default ports are not allowed.";
            return false;
        }
        if (!string.IsNullOrEmpty(parsed.UserInfo))
        {
            error = "Credentials in the URL are not allowed.";
            return false;
        }
        if (IPAddress.TryParse(parsed.IdnHost, out _) || !options.AllowedHosts.Contains(parsed.IdnHost))
        {
            error = "The host is not on the allowlist.";
            return false;
        }

        uri = parsed;
        error = null;
        return true;
    }

    /// <summary>Second line of defense: refuse to connect to internal addresses, whatever DNS says.</summary>
    public static bool IsBlockedAddress(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();

        if (IPAddress.IsLoopback(address) || address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any)
            || address.Equals(IPAddress.Broadcast) || address.Equals(IPAddress.IPv6None))
        {
            return true;
        }

        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            // Link-local fe80::/10, site-local fec0::/10, unique local fc00::/7, multicast ff00::/8
            return address.IsIPv6LinkLocal || address.IsIPv6SiteLocal || address.IsIPv6UniqueLocal || address.IsIPv6Multicast;
        }

        var b = address.GetAddressBytes();
        return b[0] switch
        {
            0 => true,                                  // 0.0.0.0/8
            10 => true,                                 // 10.0.0.0/8
            100 when b[1] >= 64 && b[1] <= 127 => true, // 100.64.0.0/10 carrier-grade NAT
            127 => true,                                // 127.0.0.0/8 loopback
            169 when b[1] == 254 => true,               // 169.254.0.0/16 link-local, cloud metadata
            172 when b[1] >= 16 && b[1] <= 31 => true,  // 172.16.0.0/12
            192 when b[1] == 168 => true,               // 192.168.0.0/16
            >= 224 => true,                             // multicast and reserved
            _ => false,
        };
    }

    /// <summary>
    /// A handler that resolves DNS itself and connects only to public addresses.
    /// This also stops DNS rebinding: the address that is checked is the address we connect to.
    /// </summary>
    public static SocketsHttpHandler CreateHardenedHandler() => new()
    {
        AllowAutoRedirect = false, // a redirect to http://169.254.169.254 would skip TryValidate
        UseProxy = false,
        ConnectTimeout = TimeSpan.FromSeconds(5),
        ConnectCallback = async (context, cancellationToken) =>
        {
            var addresses = await Dns.GetHostAddressesAsync(context.DnsEndPoint.Host, cancellationToken);
            if (addresses.Length == 0 || addresses.Any(IsBlockedAddress))
            {
                throw new HttpRequestException($"Refusing to connect to '{context.DnsEndPoint.Host}': it resolves to a blocked address.");
            }

            var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                await socket.ConnectAsync(addresses, context.DnsEndPoint.Port, cancellationToken);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        },
    };
}
