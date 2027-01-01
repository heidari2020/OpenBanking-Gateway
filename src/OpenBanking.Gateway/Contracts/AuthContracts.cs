namespace OpenBanking.Gateway.Contracts;

public sealed record TokenRequest(string ClientId, string ClientSecret);
public sealed record RefreshRequest(string RefreshToken);

public sealed record TokenResponse(
    string AccessToken,
    string RefreshToken,
    string TokenType,
    int ExpiresIn,
    DateTime ExpiresAtUtc,
    string Scope);
