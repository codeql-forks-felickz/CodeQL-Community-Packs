// The `Web.config` in this directory denies anonymous users for the controllers below it.
using System.Web.Mvc;

namespace Classic.Protected
{
    public class Store
    {
        public void Remove(int id) { }
    }

    [System.Web.Mvc.Authorize]
    public class ProtectedController : System.Web.Mvc.Controller
    {
        private readonly Store _store = new Store();

        // GOOD: `Web.config` denies anonymous users, so `[AllowAnonymous]` has no effect here.
        [System.Web.Mvc.AllowAnonymous]
        [System.Web.Mvc.HttpPost]
        public ActionResult Remove(int id)
        {
            _store.Remove(id);
            return View();
        }
    }
}
