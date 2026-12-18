using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Authorization;
using Microsoft.Extensions.DependencyInjection;

public class Setup
{
    public void ConfigureServices(IServiceCollection services)
    {
        services.AddControllers();
        services.Configure<MvcOptions>(o =>
        {
            o.Filters.Add(typeof(AuthorizeFilter));
            var anonymous = new AllowAnonymousFilter();
            o.Filters.Add(anonymous);
            o.Filters.Remove(anonymous);
        });
    }
}

public class ItemsController : Controller
{
    [HttpPost]
    public IActionResult SaveItem() => Ok(null);
}
