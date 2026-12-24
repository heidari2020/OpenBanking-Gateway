using Microsoft.AspNetCore.Mvc;
using OpenBanking.Gateway.Security;

namespace OpenBanking.Gateway.Controllers;

[ApiController]
[Route("api/auth")]
public sealed class AuthController(TokenService tokenService, RsaKeyManager keyManager) : ControllerBase
{
    // Test Clients
    private static readonly Dictionary<string, (string Secret, string Scope)> AllowedClients = new()
    {
        ["fintech-partner-01"] = ("partner-dev-secret-change-in-prod", "payments.read payments.write")
    };

    public sealed record TokenRequest(string ClientId, string ClientSecret);

    [HttpPost("token")]
    public IActionResult IssueToken([FromBody] TokenRequest request)
    {
        if (!AllowedClients.TryGetValue(request.ClientId, out var client) ||
            client.Secret != request.ClientSecret)
        {
            return Unauthorized(new { error = "invalid_client" });
        }

        var (accessToken, expiresAt) = tokenService.GenerateAccessToken(request.ClientId, client.Scope);

        return Ok(new
        {
            access_token = accessToken,
            token_type = "Bearer",
            expires_in = 900,
            expires_at_utc = expiresAt,
            scope = client.Scope
        });
    }

    [HttpGet("public-key")]
    public IActionResult GetPublicKey() => Content(keyManager.ExportPublicKeyPem(), "text/plain");
}
