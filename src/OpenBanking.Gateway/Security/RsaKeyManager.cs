using System.Security.Cryptography;
using Microsoft.IdentityModel.Tokens;

namespace OpenBanking.Gateway.Security;

public sealed class RsaKeyManager : IDisposable
{
    private readonly RSA _rsa;

    public RsaSecurityKey SigningKey { get; }
    public RsaSecurityKey ValidationKey { get; }

    public RsaKeyManager(IConfiguration configuration)
    {
        _rsa = RSA.Create(2048);

        var privateKeyPem = configuration["Jwt:PrivateKeyPem"];
        if (!string.IsNullOrWhiteSpace(privateKeyPem))
        {
            _rsa.ImportFromPem(privateKeyPem);
        }
        else
        {
            throw new InvalidOperationException(
                "RSA Private Key is missing. Set 'Jwt:PrivateKeyPem' in dotnet user-secrets or Azure Key Vault.");
        }

        SigningKey = new RsaSecurityKey(_rsa) { KeyId = "openbanking-key-v1" };

        var publicRsa = RSA.Create();
        publicRsa.ImportRSAPublicKey(_rsa.ExportRSAPublicKey(), out _);
        ValidationKey = new RsaSecurityKey(publicRsa) { KeyId = "openbanking-key-v1" };
    }

    public string ExportPublicKeyPem() => _rsa.ExportSubjectPublicKeyInfoPem();

    public void Dispose() => _rsa.Dispose();
}
