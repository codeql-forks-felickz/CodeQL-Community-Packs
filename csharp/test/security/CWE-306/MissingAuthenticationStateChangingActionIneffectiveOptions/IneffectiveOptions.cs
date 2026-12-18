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
            AddProtection(builder.Services);
        }

        var detached = new ServiceCollection();
        detached.AddControllers(o => o.Filters.Add<AuthorizeFilter>());
        detached.AddAuthorization(o =>
            o.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());
        detached.AddAuthorizationBuilder()
            .SetFallbackPolicy(new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());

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

        builder.Services.AddControllers(o =>
        {
            o.Filters.Add<AuthorizeFilter>();
            o.Filters.RemoveAt(0);
        });

        builder.Services.AddControllers(o =>
        {
            var filter = protect ? new AuthorizeFilter() : new AuthorizeFilter("Other");
            o.Filters.Add(filter);
        });

        builder.Services.AddAuthorization(o =>
        {
            var protectedPolicy = new AuthorizationPolicyBuilder();
            protectedPolicy.RequireAuthenticatedUser();
            var selected = protect ? protectedPolicy : new AuthorizationPolicyBuilder();
            o.FallbackPolicy = selected.Build();
        });

        var app = builder.Build();
        app.MapControllers();
    }

    private static void AddProtection(IServiceCollection services)
    {
        services.AddControllers(o => o.Filters.Add<AuthorizeFilter>());
        services.AddAuthorization(o =>
            o.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());
    }

    private static void UnusedProtection(IServiceCollection services)
    {
        services.AddControllers(o => o.Filters.Add<AuthorizeFilter>());
    }
}

public class ItemsController : Controller
{
    [HttpPost]
    public IActionResult SaveItem() => Ok(null); // $ Alert[cs/web/missing-authentication-state-changing-action]
}
