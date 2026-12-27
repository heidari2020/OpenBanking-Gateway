using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;

namespace OpenBanking.Gateway.Controllers;

[ApiController]
[Route("api/banking")]
[Authorize]
[EnableRateLimiting("BankingApiPolicy")]
public sealed class BankingProxyController : ControllerBase
{
    [HttpGet("accounts")]
    public IActionResult GetAccounts()
    {
        var clientId = User.FindFirst("client_id")?.Value ?? "unknown";

        return Ok(new
        {
            client_id = clientId,
            accounts = new[]
            {
                new { iban = "DE89370400440532013000", balance = 15240.50m, currency = "EUR" },
                new { iban = "DE44500105175407324931", balance = 4890.00m, currency = "EUR" }
            }
        });
    }
}
