// An enforcing fallback policy built through an alias and applied by Startup middleware.
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;

namespace Fallback
{
    public class Setup
    {
        public void ConfigureServices(IServiceCollection services)
        {
            services.AddAuthorization(options =>
            {
                var builder = new AuthorizationPolicyBuilder();
                var alias = builder;
                alias.RequireAuthenticatedUser();
                options.FallbackPolicy = builder.RequireRole("Admin").Build();
                options.AddPolicy("Display",
                    new AuthorizationPolicyBuilder().RequireAssertion(_ => true).Build());
            });
        }

        public void Configure(IApplicationBuilder app)
        {
            app.UseRouting();
            app.UseAuthorization();
            app.UseEndpoints(endpoints => endpoints.MapControllers());
        }
    }

    public class Store
    {
        public void Remove(int id) { }
    }

    public class ItemsController : Controller
    {
        private readonly Store _store = new Store();

        // GOOD: the fallback policy requires an authenticated user.
        [HttpPost]
        public IActionResult DeleteItem(int id)
        {
            _store.Remove(id);
            return Ok(null);
        }

        [Authorize(Policy = "Display")]
        [HttpPost]
        public IActionResult SaveDisplay() => Ok(null); // $ Alert[cs/web/missing-authentication-state-changing-action]
    }
}
