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
}
