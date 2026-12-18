using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;

namespace PermissiveRoutePolicy
{
    public class Setup
    {
        public void Configure(WebApplicationBuilder builder)
        {
            builder.Services.AddAuthorization(o =>
                o.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());
            var endpoints = builder.Build();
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
