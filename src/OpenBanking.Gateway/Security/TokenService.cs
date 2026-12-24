using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using Microsoft.IdentityModel.Tokens;

namespace OpenBanking.Gateway.Security;

public sealed class TokenService(RsaKeyManager keyManager, IConfiguration configuration)
{
    public (string AccessToken, DateTime ExpiresAtUtc) GenerateAccessToken(string clientId, string scope)
    {
        var issuer = configuration["Jwt:Issuer"] ?? "https://gateway.openbanking.local";
        var audience = configuration["Jwt:Audience"] ?? "openbanking-internal-services";
        var expiresAt = DateTime.UtcNow.AddMinutes(15);

        var claims = new List<Claim>
        {
            new(JwtRegisteredClaimNames.Sub, clientId),
            new(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString()),
            new("client_id", clientId),
            new("scope", scope)
        };

        var credentials = new SigningCredentials(keyManager.SigningKey, SecurityAlgorithms.RsaSha256);

        var token = new JwtSecurityToken(
            issuer: issuer,
            audience: audience,
            claims: claims,
            notBefore: DateTime.UtcNow,
            expires: expiresAt,
            signingCredentials: credentials);

        var tokenString = new JwtSecurityTokenHandler().WriteToken(token);
        return (tokenString, expiresAt);
    }
}
