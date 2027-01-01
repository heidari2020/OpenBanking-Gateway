using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Options;

namespace OpenBanking.Gateway.Security;

public sealed record ClientDefinition(string ClientId, string Secret, string Scope);

public sealed class ClientOptions
{
    public List<ClientDefinition> Clients { get; init; } = [];
}

public interface IClientCredentialValidator
{
    bool TryValidate(string clientId, string clientSecret, out ClientDefinition? client);
}

public sealed class ConfigurationClientCredentialValidator(IOptions<ClientOptions> options)
    : IClientCredentialValidator
{
    private readonly Dictionary<string, ClientDefinition> _clients =
        options.Value.Clients.ToDictionary(c => c.ClientId, StringComparer.Ordinal);

    public bool TryValidate(string clientId, string clientSecret, out ClientDefinition? client)
    {
        client = null;
        if (string.IsNullOrWhiteSpace(clientId) || string.IsNullOrWhiteSpace(clientSecret))
            return false;

        if (!_clients.TryGetValue(clientId, out var candidate))
            return false;

        var left = Encoding.UTF8.GetBytes(candidate.Secret);
        var right = Encoding.UTF8.GetBytes(clientSecret);

        if (left.Length != right.Length || !CryptographicOperations.FixedTimeEquals(left, right))
            return false;

        client = candidate;
        return true;
    }
}
