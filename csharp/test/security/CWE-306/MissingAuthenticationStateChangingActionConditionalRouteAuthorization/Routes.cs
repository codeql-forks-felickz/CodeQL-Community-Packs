using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;

namespace ConditionalRoute
{
    public class Setup
    {
        public void Configure(IEndpointRouteBuilder endpoints, bool protect)
        {
            var mapping = endpoints.MapControllers();
            RequireAuthorization(mapping);
            if (protect)
                mapping.RequireAuthorization();
        }

        private static void RequireAuthorization(ControllerActionEndpointConventionBuilder mapping) { }
    }

    public class ItemsController : Controller
    {
        [HttpPost]
        public IActionResult SaveItem() => Ok(null); // $ Alert[cs/web/missing-authentication-state-changing-action]
    }
}
