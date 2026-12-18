using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Authorization;
using Microsoft.Extensions.DependencyInjection;

public class Setup
{
    public void Configure(WebApplicationBuilder builder, bool protect)
    {
        builder.Services.AddControllers();

        if (protect)
        {
            builder.Services.AddControllers(o => o.Filters.Add(new AuthorizeFilter()));
            builder.Services.AddAuthorization(o =>
                o.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());
        }

        builder.Services.AddControllers(o =>
        {
            var filter = new AuthorizeFilter();
            var filters = o.Filters;
            filters.Add(filter);
            o.Filters.Remove(filter);
        });

        builder.Services.AddControllers(o =>
        {
            o.Filters.Add<AuthorizeFilter>();
            o.Filters.Clear();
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
