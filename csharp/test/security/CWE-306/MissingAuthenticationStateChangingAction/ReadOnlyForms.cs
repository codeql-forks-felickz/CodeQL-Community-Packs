// Controller and action names that look like edits, and block-bodied read-only form actions.
using Microsoft.AspNetCore.Mvc;

namespace ReadOnlyForms
{
    public class Card { }

    public class CardStore
    {
        public Card Find(int id) => null;
        public Card Delete(int id) => new Card();
        public void Remove(Card c) { }
    }

    // The word "Credit" in the controller name must not make its actions state-changing.
    public class CreditCardsController : Controller
    {
        private readonly CardStore _store = new CardStore();

        // GOOD: a read-only action of a controller with `edit` in a substring of its name.
        public IActionResult Index()
        {
            return View();
        }

        // GOOD: block-bodied GET form that only shows a view or not-found.
        public IActionResult Edit(int? id)
        {
            if (id == null)
                return NotFound();
            var card = _store.Find(id.Value);
            if (card == null)
                return NotFound();
            return View(card);
        }

        public IActionResult EditCard(int? id)
        {
            if (id == null)
                return new BadRequestResult();
            ViewData["Heading"] = "Edit card";
            ViewBag.Message = "Preview";
            return View(_store.Find(id.Value));
        }

        // BAD: removes data without any authorization.
        public IActionResult Delete(int id) // $ Alert[cs/web/missing-authentication-state-changing-action]
        {
            _store.Remove(_store.Find(id));
            return RedirectToAction("Index");
        }

        public IActionResult DeleteAndDisplay(int id) // $ Alert[cs/web/missing-authentication-state-changing-action]
        {
            var card = _store.Delete(id);
            return View(card);
        }

        public IActionResult RemoveAndDisplay(int id) => View(_store.Delete(id)); // $ Alert[cs/web/missing-authentication-state-changing-action]

        public void RemoveCard(int id) => _store.Remove(_store.Find(id)); // $ Alert[cs/web/missing-authentication-state-changing-action]

        [AcceptVerbs("HEAD", "POST")]
        public IActionResult Publish() => View(); // $ Alert[cs/web/missing-authentication-state-changing-action]

        [AcceptVerbs("GET")]
        public IActionResult SaveItem(int id) => Ok(id);

        [CustomPost]
        public IActionResult PublishCard() => Ok(null); // $ Alert[cs/web/missing-authentication-state-changing-action]

        [CustomGet]
        public IActionResult SaveCard() => Ok(null);
    }

    public class CustomPostAttribute : HttpPostAttribute { }
    public class CustomGetAttribute : HttpGetAttribute { }
}
