using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using OpenBanking.Gateway.Security;

namespace OpenBanking.Gateway.Controllers;

[ApiController]
[Route("api/auth")]
[EnableRateLimiting("BankingApiPolicy")]
public sealed class AuthController(
    TokenService tokenService,
    RsaKeyManager keyManager,
    RefreshTokenStore refreshTokenStore) : ControllerBase
{
    private static readonly Dictionary<string, (string Secret, string Scope)> AllowedClients = new()
    {
        ["fintech-partner-01"] = ("partner-dev-secret-change-in-prod", "payments.read payments.write")
    };

    public sealed record TokenRequest(string ClientId, string ClientSecret);
    public sealed record RefreshRequest(string RefreshToken);

    [HttpPost("token")]
    public IActionResult IssueToken([FromBody] TokenRequest request)
    {
        if (!AllowedClients.TryGetValue(request.ClientId, out var client) ||
            client.Secret != request.ClientSecret)
        {
            return Unauthorized(new { error = "invalid_client" });
        }

        var (accessToken, expiresAt) = tokenService.GenerateAccessToken(request.ClientId, client.Scope);
        var refreshToken = refreshTokenStore.Create(request.ClientId, client.Scope);

        return Ok(new
        {
            access_token = accessToken,
            refresh_token = refreshToken.Token,
            token_type = "Bearer",
            expires_in = 900,
            expires_at_utc = expiresAt,
            scope = client.Scope
        });
    }

    [HttpPost("refresh")]
    public IActionResult Refresh([FromBody] RefreshRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.RefreshToken))
        {
            return BadRequest(new { error = "refresh_token_required" });
        }

        var (success, newRefreshToken, error) = refreshTokenStore.Rotate(request.RefreshToken);
        if (!success || newRefreshToken is null)
        {
            return Unauthorized(new { error });
        }

        var (accessToken, expiresAt) = tokenService.GenerateAccessToken(
            newRefreshToken.ClientId,
            newRefreshToken.Scope);

        return Ok(new
        {
            access_token = accessToken,
            refresh_token = newRefreshToken.Token,
            token_type = "Bearer",
            expires_in = 900,
            expires_at_utc = expiresAt,
            scope = newRefreshToken.Scope
        });
    }

    [HttpGet("public-key")]
    public IActionResult GetPublicKey() => Content(keyManager.ExportPublicKeyPem(), "text/plain");
}
