using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;

namespace FallbackBuilder
{
    public class Setup
    {
        public void Configure()
        {
            var builder = WebApplication.CreateBuilder();
            var policy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build();
            builder.Services.AddAuthorizationBuilder().SetFallbackPolicy(policy);
            var app = builder.Build();
            app.MapControllers();
        }
    }

    public class ItemsController : Controller
    {
        [HttpPost]
        public IActionResult SaveItem() => Ok(null);
    }
}
