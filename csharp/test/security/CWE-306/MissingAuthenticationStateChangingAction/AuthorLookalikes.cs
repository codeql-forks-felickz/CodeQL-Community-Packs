// Names and filters that resemble authentication but do not authenticate the caller.
using System;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;

namespace Lookalikes
{
    public class AuthorStore
    {
        public string AuthorName = "";
        public void Save(string name) { }
    }

    [AttributeUsage(AttributeTargets.Class | AttributeTargets.Method)]
    public class AuthorAttribute : Attribute
    {
        public AuthorAttribute(string name) { }
    }

    // Derives from the framework authorization attribute: a real requirement.
    public class CustomAuthorizeAttribute : AuthorizeAttribute { }

    // A no-op implementation of an authorization filter interface.
    [AttributeUsage(AttributeTargets.Class | AttributeTargets.Method)]
    public class SessionRequiredAttribute : Attribute, IAuthorizationFilter
    {
        public void OnAuthorization(AuthorizationFilterContext context) { }
    }

    public class LookalikesController : Controller
    {
        private readonly AuthorStore _store = new AuthorStore();

        // BAD: calls on a type and members named `Author` do not check the caller.
        [HttpPost]
        public IActionResult UpdateAuthor(string name) // $ Alert[cs/web/missing-authentication-state-changing-action]
        {
            _store.AuthorName = name;
            _store.Save(_store.AuthorName);
            return Ok(null);
        }

        // BAD: an `[Author]` attribute is not an authorization attribute.
        [Author("someone")]
        [HttpPost]
        public IActionResult SaveNotes(string notes) // $ Alert[cs/web/missing-authentication-state-changing-action]
        {
            _store.Save(notes);
            return Ok(null);
        }

        // BAD: `[RequireHttps]` and `[ValidateAntiForgeryToken]` do not authenticate the caller.
        [RequireHttps]
        [ValidateAntiForgeryToken]
        [HttpPost]
        public IActionResult SaveSecure(string notes) // $ Alert[cs/web/missing-authentication-state-changing-action]
        {
            _store.Save(notes);
            return Ok(null);
        }

        // GOOD: a custom attribute that derives from `[Authorize]`.
        [CustomAuthorize]
        [HttpPost]
        public IActionResult SaveCustom(string notes)
        {
            _store.Save(notes);
            return Ok(null);
        }

        // BAD: this custom filter does not authenticate the caller.
        [SessionRequired]
        [HttpPost]
        public IActionResult SaveFiltered(string notes) // $ Alert[cs/web/missing-authentication-state-changing-action]
        {
            _store.Save(notes);
            return Ok(null);
        }
    }
}
