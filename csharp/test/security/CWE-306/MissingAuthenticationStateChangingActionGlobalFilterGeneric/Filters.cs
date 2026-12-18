using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Authorization;
using Microsoft.Extensions.DependencyInjection;

namespace GlobalFilterGeneric
{
    public class Setup
    {
        public void Configure(IServiceCollection services)
        {
            services.AddControllers();
            services.PostConfigure<MvcOptions>(options => options.Filters.Add<AuthorizeFilter>());
        }
    }

    public class ItemsController : Controller
    {
        [HttpPost]
        public IActionResult SaveItem(int id) => Ok(null);
    }
}
