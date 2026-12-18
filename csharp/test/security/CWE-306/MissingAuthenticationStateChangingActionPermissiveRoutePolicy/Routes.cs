using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;

namespace PermissiveRoutePolicy
{
    public class Setup
    {
        public void Configure(IEndpointRouteBuilder endpoints)
        {
            var policy = new AuthorizationPolicyBuilder().RequireAssertion(_ => true).Build();
            endpoints.MapControllers().RequireAuthorization(policy);
        }
    }

    public class ItemsController : Controller
    {
        [HttpPost]
        public IActionResult SaveItem() => Ok(null); // $ Alert[cs/web/missing-authentication-state-changing-action]
    }
}
