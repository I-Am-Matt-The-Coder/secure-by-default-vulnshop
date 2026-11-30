using System.Text;
using Microsoft.Extensions.Options;

namespace VulnShop.Security;

/// <summary>Chapter 5: the key that signs every access token VulnShop issues.</summary>
public sealed class JwtSigningKeyOptions
{
    public const string Section = "Jwt";

    public string? SigningKey { get; set; }
}

// FIX (ch05): outside Development the app refuses to start with a missing, short or published signing key.
public sealed class JwtSigningKeyValidator(IHostEnvironment environment) : IValidateOptions<JwtSigningKeyOptions>
{
    /// <summary>HS256 needs at least 256 bits of key material.</summary>
    public const int MinimumKeyBytes = 32;

    /// <summary>
    /// The key committed in appsettings.Development.json. It is public (the repository is public),
    /// so a token signed with it proves nothing.
    /// </summary>
    public const string PublishedDevelopmentKey = "dev-only-signing-key-change-me-chapter-05-explains-why-0123456789";

    public ValidateOptionsResult Validate(string? name, JwtSigningKeyOptions options)
    {
        if (environment.IsDevelopment()) return ValidateOptionsResult.Success;

        var key = options.SigningKey;
        if (string.IsNullOrWhiteSpace(key))
            return ValidateOptionsResult.Fail("Jwt:SigningKey is missing: load it from a secret store (environment variable, Key Vault).");
        if (key == PublishedDevelopmentKey)
            return ValidateOptionsResult.Fail("Jwt:SigningKey is the published development key: anyone can sign tokens with it.");
        if (Encoding.UTF8.GetByteCount(key) < MinimumKeyBytes)
            return ValidateOptionsResult.Fail($"Jwt:SigningKey must be at least {MinimumKeyBytes} bytes of random data.");

        return ValidateOptionsResult.Success;
    }
}

public static class SigningKeyPolicyExtensions
{
    public static void AddSigningKeyValidation(this IServiceCollection services, IConfiguration config)
    {
        services.AddOptions<JwtSigningKeyOptions>().Bind(config.GetSection(JwtSigningKeyOptions.Section)).ValidateOnStart();
        services.AddSingleton<IValidateOptions<JwtSigningKeyOptions>, JwtSigningKeyValidator>();
    }
}
