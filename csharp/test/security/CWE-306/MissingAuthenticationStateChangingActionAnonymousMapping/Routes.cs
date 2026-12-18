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
            endpoints.MapControllers().RequireAuthorization();
            endpoints.MapAreaControllerRoute("public", "Public", "public/{action}")
                .RequireAuthorization().AllowAnonymous();
        }
    }

    [Authorize]
    [Area("Public")]
    public class ItemsController : Controller
    {
        [HttpPost]
        public IActionResult SaveItem() => Ok(null); // $ Alert[cs/web/missing-authentication-state-changing-action]
    }

    [Authorize]
    [Area("Admin")]
    public class AdminController : Controller
    {
        [HttpPost]
        public IActionResult SaveAdminItem() => Ok(null);
    }
}
