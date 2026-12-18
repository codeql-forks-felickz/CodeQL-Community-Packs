using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;

namespace AnonymousMapping
{
    public class Setup
    {
        public void Configure(IEndpointRouteBuilder endpoints)
        {
            endpoints.MapControllers().RequireAuthorization().AllowAnonymous();
        }
    }

    [Authorize]
    public class ItemsController : Controller
    {
        [HttpPost]
        public IActionResult SaveItem() => Ok(null); // $ Alert[cs/web/missing-authentication-state-changing-action]
    }
}
