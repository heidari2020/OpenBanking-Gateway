using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;
using OpenBanking.Gateway.Security;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddControllers();
builder.Services.AddOpenApi();

var rsaKeyManager = new RsaKeyManager(builder.Configuration);
builder.Services.AddSingleton(rsaKeyManager);
builder.Services.AddScoped<TokenService>();

builder.Services
    .AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = builder.Configuration["Jwt:Issuer"] ?? "https://gateway.openbanking.local",
            ValidateAudience = true,
            ValidAudience = builder.Configuration["Jwt:Audience"] ?? "openbanking-internal-services",
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = rsaKeyManager.ValidationKey,
            ValidateLifetime = true,
            ClockSkew = TimeSpan.Zero
        };
    });

builder.Services.AddAuthorization();

var app = builder.Build();

if (app.Environment.IsDevelopment())
{
    app.MapOpenApi();
}

app.UseAuthentication();
app.UseAuthorization();
app.MapControllers();

app.Run();

// for test
public partial class Program;
