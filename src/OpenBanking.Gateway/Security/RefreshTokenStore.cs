using System.Collections.Concurrent;
using System.Linq;
using System.Security.Cryptography;

namespace OpenBanking.Gateway.Security;

public sealed class RefreshTokenStore
{
    private readonly ConcurrentDictionary<string, RefreshToken> _tokens = new();

    public RefreshToken Create(string clientId, string scope, int validDays = 7)
    {
        var tokenValue = Base64UrlEncode(RandomNumberGenerator.GetBytes(64));

        var token = new RefreshToken
        {
            Token = tokenValue,
            ClientId = clientId,
            Scope = scope,
            ValidDays = validDays,
            ExpiryDate = DateTime.UtcNow.AddDays(validDays),
            IsRevoked = false
        };

        _tokens[token.Token] = token;
        return token;
    }

    public (bool Success, RefreshToken? NewToken, string? Error) Rotate(string incomingToken)
    {
        if (!_tokens.TryGetValue(incomingToken, out var existing))
            return (false, null, "invalid_refresh_token");

        lock (existing.SyncRoot)
        {
            // Reuse Detection
            if (existing.IsRevoked)
            {
                RevokeAllForClient(existing.ClientId);
                return (false, null, "token_reuse_detected_all_sessions_revoked");
            }

            if (existing.IsExpired)
            {
                existing.IsRevoked = true;
                return (false, null, "refresh_token_expired");
            }

            var newToken = Create(existing.ClientId, existing.Scope, existing.ValidDays);
            existing.IsRevoked = true;
            existing.ReplacedByToken = newToken.Token;

            return (true, newToken, null);
        }
    }

    public void RevokeAllForClient(string clientId)
    {
        foreach (var entry in _tokens.Values.Where(t => t.ClientId == clientId))
        {
            lock (entry.SyncRoot)
            {
                entry.IsRevoked = true;
            }
        }
    }

    private static string Base64UrlEncode(byte[] bytes) =>
        Convert.ToBase64String(bytes)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
}
