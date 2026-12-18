using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Authorization;
using Microsoft.Extensions.DependencyInjection;

public class Setup
{
    public void ConfigureServices(IServiceCollection services)
    {
        services.AddControllers(o =>
        {
            o.EnableEndpointRouting = false;
            o.Filters.Add<AuthorizeFilter>();
            o.Filters.Add(new AllowAnonymousFilter());
        });
    }

    public void Configure(IApplicationBuilder app) => app.UseMvc();
}

public class ItemsController : Controller
{
    [HttpPost]
    public IActionResult SaveItem() => Ok(null); // $ Alert[cs/web/missing-authentication-state-changing-action]

    [Authorize]
    [HttpPost]
    public IActionResult SaveOtherItem() => Ok(null); // $ Alert[cs/web/missing-authentication-state-changing-action]
}
