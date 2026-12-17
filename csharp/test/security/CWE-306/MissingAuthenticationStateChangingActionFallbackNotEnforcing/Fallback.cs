// A fallback policy that does not require an authenticated user does not protect actions.
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace FallbackNotEnforcing
{
    public class Setup
    {
        public void Configure(AuthorizationOptions options)
        {
            options.FallbackPolicy = new AuthorizationPolicyBuilder().Build();
        }
    }

    public class Store
    {
        public void Remove(int id) { }
    }

    public class ItemsController : Controller
    {
        private readonly Store _store = new Store();

        // BAD: the fallback policy does not require an authenticated user.
        [HttpPost]
        public IActionResult DeleteItem(int id) // $ Alert[cs/web/missing-authentication-state-changing-action]
        {
            _store.Remove(id);
            return Ok(null);
        }
    }
}
