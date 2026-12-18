// Classic ASP.NET MVC and Web API controllers.
using System.Web.Mvc;

namespace Classic
{
    public class Setup
    {
        public void RegisterFilters()
        {
            GlobalFilters.Filters.Add(new System.Web.Mvc.AuthorizeAttribute());
        }
    }

    public class Store
    {
        public void Remove(int id) { }
        public void Save(string value) { }
        public object Find(int id) => null;
    }

    // GOOD: `Credit` in the controller name must not make `Index` an edit.
    public class CreditCardsController : System.Web.Mvc.Controller
    {
        public ActionResult Index()
        {
            return View();
        }

        // GOOD: block-bodied read-only form.
        public ActionResult Edit(int? id)
        {
            if (id == null)
                return new HttpNotFoundResult();
            return View();
        }
    }

    public class CurrencyExchangeController : System.Web.Mvc.Controller
    {
        public ActionResult Index()
        {
            return View();
        }

        // The global MVC filter protects this action but does not protect ItemsController.
        [System.Web.Mvc.HttpPost]
        public ActionResult SaveItem() => View();
    }

    [System.Web.Mvc.Authorize]
    public class UnprotectedController : System.Web.Mvc.Controller
    {
        private readonly Store _store = new Store();

        // BAD: same action as in the `Protected` directory, but no `Web.config` denies anonymous users.
        [System.Web.Mvc.AllowAnonymous]
        [System.Web.Mvc.HttpPost]
        public ActionResult Remove(int id) // $ Alert[cs/web/missing-authentication-state-changing-action]
        {
            _store.Remove(id);
            return View();
        }
    }

    public class ItemsController : System.Web.Http.ApiController
    {
        private readonly Store _store = new Store();

        // BAD: classic Web API maps `Post*` to POST by naming convention.
        public void Post(string value) // $ Alert[cs/web/missing-authentication-state-changing-action]
        {
            _store.Save(value);
        }

        // BAD: `Put*` maps to PUT.
        public void PutItem(int id, string value) // $ Alert[cs/web/missing-authentication-state-changing-action]
        {
            _store.Save(value);
        }

        // BAD: `Delete*` maps to DELETE.
        public void Delete(int id) // $ Alert[cs/web/missing-authentication-state-changing-action]
        {
            _store.Remove(id);
        }

        // GOOD: `Get*` maps to GET.
        public object GetItem(int id)
        {
            return _store.Find(id);
        }

        // GOOD: an explicit `[HttpGet]` overrides the naming convention.
        [System.Web.Http.HttpGet]
        public object PostalCodes()
        {
            return _store.Find(0);
        }

        // GOOD: requires authorization.
        [System.Web.Http.Authorize]
        [System.Web.Mvc.AllowAnonymous]
        public void PutProtected(int id, string value)
        {
            _store.Save(value);
        }

        [System.Web.Mvc.Authorize]
        [System.Web.Mvc.HttpGet]
        public void PostWithForeignAttributes() => _store.Save("fixed item"); // $ Alert[cs/web/missing-authentication-state-changing-action]
    }
}
