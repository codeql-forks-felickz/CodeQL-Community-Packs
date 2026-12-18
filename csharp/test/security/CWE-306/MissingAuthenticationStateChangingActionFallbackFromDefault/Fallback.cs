using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;

namespace FallbackFromDefault
{
    public class Setup
    {
        public void Configure()
        {
            var builder = WebApplication.CreateBuilder();
            builder.Services.AddAuthorization(options =>
            {
                options.DefaultPolicy = new AuthorizationPolicyBuilder().RequireAssertion(_ => true).Build();
                options.FallbackPolicy = options.DefaultPolicy;
            });
            var app = builder.Build();
            app.MapControllers();
        }
    }

    public class ItemsController : Controller
    {
        [HttpPost]
        public IActionResult SaveItem() => Ok(null); // $ Alert[cs/web/missing-authentication-state-changing-action]
    }
}
