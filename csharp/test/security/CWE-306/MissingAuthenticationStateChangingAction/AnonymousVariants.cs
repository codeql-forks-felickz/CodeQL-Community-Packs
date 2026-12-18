// Interactions between `[AllowAnonymous]` and other authorization requirements.
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace AnonymousVariants
{
    public class DocumentStore
    {
        public void Publish(int id) { }
        public void Create(string title) { }
    }

    public class OpenController : Controller
    {
        private readonly DocumentStore _store = new DocumentStore();

        // BAD: `[AllowAnonymous]` alone is not an authorization requirement.
        [AllowAnonymous]
        [HttpPost]
        public IActionResult CreateDocument(string title) // $ Alert[cs/web/missing-authentication-state-changing-action]
        {
            _store.Create(title);
            return Ok(null);
        }
    }

    [Authorize]
    public class DocumentsController : Controller
    {
        private readonly DocumentStore _store = new DocumentStore();

        // BAD: overrides the controller-level `[Authorize]` and acts on a resource by ID.
        [AllowAnonymous]
        [HttpPost]
        public IActionResult PublishDocument(int id) // $ Alert[cs/web/missing-authentication-state-changing-action]
        {
            _store.Publish(id);
            return Ok(null);
        }

        // GOOD: protected by the controller-level `[Authorize]`.
        [HttpPost]
        public IActionResult PublishMine(int id)
        {
            _store.Publish(id);
            return Ok(null);
        }

        [OptionalLogin]
        [HttpPost]
        public IActionResult PublishWithMarker(int id) => Ok(id); // $ Alert[cs/web/missing-authentication-state-changing-action]

        [DerivedAnonymous]
        [HttpPost]
        public IActionResult PublishWithDerivedAttribute(int id) => Ok(id); // $ Alert[cs/web/missing-authentication-state-changing-action]
    }

    public class OptionalLoginAttribute : System.Attribute, IAllowAnonymous { }

    public class DerivedAnonymousAttribute : AllowAnonymousAttribute { }

    [AllowAnonymous]
    public class AnonymousByDefaultController : Controller
    {
        private readonly DocumentStore _store = new DocumentStore();

        // BAD: the controller-level `[AllowAnonymous]` overrides the action-level `[Authorize]`.
        [Authorize]
        [HttpPost]
        public IActionResult PublishProtected(int id) // $ Alert[cs/web/missing-authentication-state-changing-action]
        {
            _store.Publish(id);
            return Ok(null);
        }

        // BAD: the controller-level `[AllowAnonymous]` applies and nothing requires authorization.
        [HttpPost]
        public IActionResult PublishOpen(int id) // $ Alert[cs/web/missing-authentication-state-changing-action]
        {
            _store.Publish(id);
            return Ok(null);
        }
    }
}
