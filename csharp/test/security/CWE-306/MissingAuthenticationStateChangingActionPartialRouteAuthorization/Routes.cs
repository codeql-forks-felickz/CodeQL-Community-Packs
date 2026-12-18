// Only one of two controller endpoint mappings, including an area mapping, requires authorization.
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;

namespace PartialRoute
{
    public class Setup
    {
        public void Configure(IEndpointRouteBuilder endpoints)
        {
            endpoints.MapControllerRoute("admin", "admin/{action}").RequireAuthorization();
            endpoints.MapAreaControllerRoute("catalog", "Catalog", "catalog/{action}");
        }
    }

    public class Store
    {
        public void Remove(int id) { }
    }

    public class ItemsController : Controller
    {
        private readonly Store _store = new Store();

        // BAD: a mapping without `RequireAuthorization()` also exposes this controller.
        [HttpPost]
        public IActionResult DeleteItem(int id) // $ Alert[cs/web/missing-authentication-state-changing-action]
        {
            _store.Remove(id);
            return Ok(null);
        }
    }
}
