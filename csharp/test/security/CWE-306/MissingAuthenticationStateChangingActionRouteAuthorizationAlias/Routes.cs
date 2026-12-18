// Every controller endpoint mapping requires authorization, through an alias.
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;

namespace RouteAlias
{
    public class Setup
    {
        public void Configure(IEndpointRouteBuilder endpoints)
        {
            var mapping = endpoints.MapControllers();
            var secured = mapping;
            secured.RequireAuthorization();
            var policy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build();
            endpoints.MapControllerRoute("items", "items/{action}").RequireAuthorization(policy);
            endpoints.MapDefaultControllerRoute()
                .RequireAuthorization(builder => builder.RequireAuthenticatedUser());
        }
    }

    public class Store
    {
        public void Remove(int id) { }
    }

    public class ItemsController : Controller
    {
        private readonly Store _store = new Store();

        // GOOD: all controller endpoints require authorization.
        [HttpPost]
        public IActionResult DeleteItem(int id)
        {
            _store.Remove(id);
            return Ok(null);
        }
    }
}
