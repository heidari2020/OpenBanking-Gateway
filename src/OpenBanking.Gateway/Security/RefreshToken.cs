namespace OpenBanking.Gateway.Security;

public sealed class RefreshToken
{
    public required string Token { get; init; }
    public required string ClientId { get; init; }
    public required string Scope { get; init; }
    public DateTime ExpiryDate { get; init; }
    public bool IsRevoked { get; set; }
    public string? ReplacedByToken { get; set; }
    public int ValidDays { get; init; } = 7;
    public object SyncRoot { get; } = new();

    public bool IsExpired => DateTime.UtcNow >= ExpiryDate;
    public bool IsActive => !IsRevoked && !IsExpired;
}
