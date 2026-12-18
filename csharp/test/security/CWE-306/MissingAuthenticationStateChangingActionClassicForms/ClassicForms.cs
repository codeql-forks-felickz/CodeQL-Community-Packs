using System.Web.Mvc;

public class CreditCardsController : Controller
{
    public ActionResult Index() => new HttpNotFoundResult();

    public ActionResult Edit(int? id)
    {
        if (id == null)
            return new HttpNotFoundResult();
        if (id < 0)
            return new HttpStatusCodeResult(400);
        return View();
    }

    [HttpPost]
    public ActionResult Save() => View(); // $ Alert[cs/web/missing-authentication-state-changing-action]

    public ActionResult Create() => View();

    public ActionResult Create(string label) // $ Alert[cs/web/missing-authentication-state-changing-action]
    {
        Record.Create(label);
        return View();
    }
}

internal static class Record
{
    public static void Create(string label) { }
}

public class CustomAuthorizationAttribute : AuthorizeAttribute
{
    protected override bool AuthorizeCore(System.Web.HttpContextBase context) => throw null;
}

[CustomAuthorization]
public class LabelsController : Controller
{
    [HttpPost]
    public ActionResult SaveLabel() => View(); // $ Alert[cs/web/missing-authentication-state-changing-action]
}

public abstract class PrivateActions : Controller
{
    [HttpPost]
    public ActionResult SavePrivate() => View();
}

[Authorize]
public class PrivateController : PrivateActions { }

public abstract class PublicActions : Controller
{
    [HttpPost]
    public ActionResult SavePublic() => View(); // $ Alert[cs/web/missing-authentication-state-changing-action]
}

public class PublicController : PublicActions { }
