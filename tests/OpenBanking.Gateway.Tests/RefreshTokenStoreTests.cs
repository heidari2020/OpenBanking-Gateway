using System.Linq;
using System.Threading.Tasks;
using OpenBanking.Gateway.Security;
using Xunit;

namespace OpenBanking.Gateway.Tests.Security;

public sealed class RefreshTokenStoreTests
{
    [Fact]
    public async Task Rotate_ConcurrentCallsWithSameToken_AllowsOnlyOneSuccessAndDetectsReuse()
    {
        var store = new RefreshTokenStore();
        var initial = store.Create("client-1", "accounts.read", validDays: 7);

        var tasks = Enumerable.Range(0, 2)
            .Select(_ => Task.Run(() => store.Rotate(initial.Token)))
            .ToArray();

        var results = await Task.WhenAll(tasks);

        Assert.Equal(1, results.Count(r => r.Success));
        Assert.Equal(1, results.Count(r => !r.Success));
        Assert.Contains(results, r =>
            !r.Success &&
            r.Error == "token_reuse_detected_all_sessions_revoked");
    }
}
