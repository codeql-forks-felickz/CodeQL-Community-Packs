// An enforcing fallback policy: direct, chained and aliased builders.
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Fallback
{
    public class Setup
    {
        public void Configure(AuthorizationOptions options)
        {
            options.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build();

            var builder = new AuthorizationPolicyBuilder();
            builder.RequireAuthenticatedUser();
            options.FallbackPolicy = builder.Build();

            options.FallbackPolicy = new AuthorizationPolicyBuilder()
                .RequireAuthenticatedUser()
                .RequireRole("Admin")
                .Build();

            var policy = options.DefaultPolicy;
            options.FallbackPolicy = policy;
        }
    }

    public class Store
    {
        public void Remove(int id) { }
    }

    public class ItemsController : Controller
    {
        private readonly Store _store = new Store();

        // GOOD: the fallback policy requires an authenticated user.
        [HttpPost]
        public IActionResult DeleteItem(int id)
        {
            _store.Remove(id);
            return Ok(null);
        }
    }
}
