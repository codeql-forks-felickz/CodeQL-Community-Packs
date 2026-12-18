// The `Web.config` in this source directory is not proof of an authorization rule for the route.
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

        [System.Web.Mvc.AllowAnonymous]
        [System.Web.Mvc.HttpPost]
        public ActionResult Remove(int id) // $ Alert[cs/web/missing-authentication-state-changing-action]
        {
            _store.Remove(id);
            return View();
        }
    }
}
