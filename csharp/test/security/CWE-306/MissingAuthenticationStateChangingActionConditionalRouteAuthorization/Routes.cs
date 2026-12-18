using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;

namespace ConditionalRoute
{
    public class Setup
    {
        public void Configure(IEndpointRouteBuilder endpoints,
            ControllerActionEndpointConventionBuilder other, bool protect)
        {
            var mapping = endpoints.MapControllers();
            RequireAuthorization(mapping);
            if (protect)
                mapping.RequireAuthorization();
            var selected = protect ? mapping : other;
            selected.RequireAuthorization();
        }

        private static void RequireAuthorization(ControllerActionEndpointConventionBuilder mapping) { }
    }

    public class ItemsController : Controller
    {
        [HttpPost]
        public IActionResult SaveItem() => Ok(null); // $ Alert[cs/web/missing-authentication-state-changing-action]
    }
}
