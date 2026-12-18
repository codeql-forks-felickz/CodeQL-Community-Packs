using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Authorization;

namespace GlobalFilterGeneric
{
    public class Setup
    {
        public void Configure(MvcOptions options)
        {
            options.Filters.Add<AuthorizeFilter>();
        }
    }

    public class ItemsController : Controller
    {
        [HttpPost]
        public IActionResult SaveItem(int id) => Ok(null);
    }
}
