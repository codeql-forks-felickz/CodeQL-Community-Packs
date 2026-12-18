using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Authorization;
using Microsoft.Extensions.DependencyInjection;

public class Setup
{
    public void ConfigureServices(IServiceCollection services)
    {
        services.AddControllers(o => o.Filters.Add(typeof(AuthorizeFilter)));
    }
}

public class ItemsController : Controller
{
    [HttpPost]
    public IActionResult SaveItem() => Ok(null);
}
