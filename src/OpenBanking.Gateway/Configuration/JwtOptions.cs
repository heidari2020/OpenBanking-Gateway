public class JwtOptions
{
    public string Issuer { get; set; } = "https://gateway.openbanking.local";
    public string Audience { get; set; } = "openbanking-internal-services";
}
