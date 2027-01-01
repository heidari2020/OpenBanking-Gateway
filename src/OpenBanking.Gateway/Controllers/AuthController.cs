using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using OpenBanking.Gateway.Contracts;
using OpenBanking.Gateway.Security;

namespace OpenBanking.Gateway.Controllers;

[ApiController]
[Route("api/auth")]
[EnableRateLimiting("BankingApiPolicy")]
public sealed class AuthController(
    TokenService tokenService,
    RsaKeyManager keyManager,
    RefreshTokenStore refreshTokenStore,
    IClientCredentialValidator clientValidator) : ControllerBase
{
    [HttpPost("token")]
    public ActionResult<TokenResponse> IssueToken([FromBody] TokenRequest request)
    {
        if (!clientValidator.TryValidate(request.ClientId, request.ClientSecret, out var client) || client is null)
            return Unauthorized(new { error = "invalid_client" });

        var refreshToken = refreshTokenStore.Create(client.ClientId, client.Scope);
        return Ok(BuildTokenResponse(client.ClientId, client.Scope, refreshToken.Token));
    }

    [HttpPost("refresh")]
    public ActionResult<TokenResponse> Refresh([FromBody] RefreshRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.RefreshToken))
            return BadRequest(new { error = "refresh_token_required" });

        var (success, newRefreshToken, error) = refreshTokenStore.Rotate(request.RefreshToken);
        if (!success || newRefreshToken is null)
            return Unauthorized(new { error });

        return Ok(BuildTokenResponse(newRefreshToken.ClientId, newRefreshToken.Scope, newRefreshToken.Token));
    }

    [HttpGet("public-key")]
    public IActionResult GetPublicKey() =>
        Content(keyManager.ExportPublicKeyPem(), "text/plain");

    private TokenResponse BuildTokenResponse(string clientId, string scope, string refreshToken)
    {
        var (accessToken, expiresAt) = tokenService.GenerateAccessToken(clientId, scope);
        var expiresIn = Math.Max(0, (int)(expiresAt - DateTime.UtcNow).TotalSeconds);

        return new TokenResponse(
            AccessToken: accessToken,
            RefreshToken: refreshToken,
            TokenType: "Bearer",
            ExpiresIn: expiresIn,
            ExpiresAtUtc: expiresAt,
            Scope: scope);
    }
}
