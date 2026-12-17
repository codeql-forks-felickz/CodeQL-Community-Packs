// Controller and action names that look like edits, and block-bodied read-only form actions.
using Microsoft.AspNetCore.Mvc;

namespace ReadOnlyForms
{
    public class Card { }

    public class CardStore
    {
        public Card Find(int id) => null;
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

        // BAD: removes data without any authorization.
        public IActionResult Delete(int id) // $ Alert[cs/web/missing-authentication-state-changing-action]
        {
            _store.Remove(_store.Find(id));
            return RedirectToAction("Index");
        }
    }
}
