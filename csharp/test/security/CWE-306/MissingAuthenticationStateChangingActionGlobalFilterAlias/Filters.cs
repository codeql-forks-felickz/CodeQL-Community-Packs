// A global authorization filter is added through a local alias and an inherited `Add`.
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Authorization;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.Extensions.DependencyInjection;

namespace GlobalFilterAlias
{
    public class Setup
    {
        public void Configure(IServiceCollection services)
        {
            services.AddControllers(options =>
            {
                var filters = options.Filters;
                var filter = new AuthorizeFilter();
                filters.Add(filter);
            });
        }
    }

    public class Store
    {
        public void Remove(int id) { }
    }

    public class ItemsController : Controller
    {
        private readonly Store _store = new Store();

        // GOOD: protected by the global authorization filter.
        [HttpPost]
        public IActionResult DeleteItem(string name)
        {
            _store.Remove(0);
            return Ok(null);
        }

        // BAD: `[AllowAnonymous]` overrides the global filter.
        [AllowAnonymous]
        [HttpPost]
        public IActionResult DeleteItemById(int id) // $ Alert[cs/web/missing-authentication-state-changing-action]
        {
            _store.Remove(id);
            return Ok(null);
        }
    }
}
