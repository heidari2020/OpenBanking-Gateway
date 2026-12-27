using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;

namespace OpenBanking.Gateway.Tests;

public sealed class AuthControllerTests
{
    private static readonly object ValidCredentials = new
    {
        clientId = "fintech-partner-01",
        clientSecret = "partner-dev-secret-change-in-prod"
    };

    [Fact]
    public async Task IssueToken_WithValidCredentials_ReturnsAccessAndRefreshTokens()
    {
        await using var factory = new GatewayWebApplicationFactory();
        var client = factory.CreateClient();

        var response = await client.PostAsJsonAsync("/api/auth/token", ValidCredentials);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var payload = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.False(string.IsNullOrWhiteSpace(payload.GetProperty("access_token").GetString()));
        Assert.False(string.IsNullOrWhiteSpace(payload.GetProperty("refresh_token").GetString()));
    }

    [Fact]
    public async Task IssueToken_WithInvalidCredentials_ReturnsUnauthorized()
    {
        await using var factory = new GatewayWebApplicationFactory();
        var client = factory.CreateClient();

        var response = await client.PostAsJsonAsync("/api/auth/token", new
        {
            clientId = "fintech-partner-01",
            clientSecret = "wrong-secret"
        });

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task ProtectedEndpoint_WithoutToken_ReturnsUnauthorized_AndWithToken_ReturnsOk()
    {
        await using var factory = new GatewayWebApplicationFactory();
        var client = factory.CreateClient();

        var unauthResponse = await client.GetAsync("/api/banking/accounts");
        Assert.Equal(HttpStatusCode.Unauthorized, unauthResponse.StatusCode);

        var tokenResponse = await client.PostAsJsonAsync("/api/auth/token", ValidCredentials);
        var tokenPayload = await tokenResponse.Content.ReadFromJsonAsync<JsonElement>();
        var accessToken = tokenPayload.GetProperty("access_token").GetString();

        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        var authResponse = await client.GetAsync("/api/banking/accounts");

        Assert.Equal(HttpStatusCode.OK, authResponse.StatusCode);
    }

    [Fact]
    public async Task RefreshToken_RotationAndReuseDetection_RevokesAllClientSessions()
    {
        await using var factory = new GatewayWebApplicationFactory();
        var client = factory.CreateClient();
        var loginRes = await client.PostAsJsonAsync("/api/auth/token", ValidCredentials);
        var t1 = (await loginRes.Content.ReadFromJsonAsync<JsonElement>())
            .GetProperty("refresh_token").GetString()!;

        var rotateRes = await client.PostAsJsonAsync("/api/auth/refresh", new { refreshToken = t1 });
        Assert.Equal(HttpStatusCode.OK, rotateRes.StatusCode);
        var t2 = (await rotateRes.Content.ReadFromJsonAsync<JsonElement>())
            .GetProperty("refresh_token").GetString()!;
        Assert.NotEqual(t1, t2);

        var reuseRes = await client.PostAsJsonAsync("/api/auth/refresh", new { refreshToken = t1 });
        Assert.Equal(HttpStatusCode.Unauthorized, reuseRes.StatusCode);

        var revokedT2Res = await client.PostAsJsonAsync("/api/auth/refresh", new { refreshToken = t2 });
        Assert.Equal(HttpStatusCode.Unauthorized, revokedT2Res.StatusCode);
    }
}
