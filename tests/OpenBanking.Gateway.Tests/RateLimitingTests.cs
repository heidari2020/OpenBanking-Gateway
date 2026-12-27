using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;

namespace OpenBanking.Gateway.Tests;

public sealed class RateLimitingTests
{
    [Fact]
    public async Task BankingEndpoint_ExceedingPermitLimit_ReturnsTooManyRequests()
    {
        await using var factory = new GatewayWebApplicationFactory();
        var client = factory.CreateClient();

        var tokenRes = await client.PostAsJsonAsync("/api/auth/token", new
        {
            clientId = "fintech-partner-01",
            clientSecret = "partner-dev-secret-change-in-prod"
        });
        var accessToken = (await tokenRes.Content.ReadFromJsonAsync<JsonElement>())
            .GetProperty("access_token").GetString();

        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);

        for (var i = 1; i <= 5; i++)
        {
            var res = await client.GetAsync("/api/banking/accounts");
            Assert.Equal(HttpStatusCode.OK, res.StatusCode);
        }

        // return TooManyRequests 
        for (var i = 6; i <= 8; i++)
        {
            var res = await client.GetAsync("/api/banking/accounts");
            Assert.Equal(HttpStatusCode.TooManyRequests, res.StatusCode);
        }
    }
}
