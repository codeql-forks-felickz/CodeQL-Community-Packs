using System.Threading.Tasks;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;

namespace LogoutTests
{
    public class SessionsController : Controller
    {
        private readonly IAntiforgery antiforgery;
        private readonly SignInManager<TestUser> signInManager;

        public Task Logout() => HttpContext.SignOutAsync(); // BAD: no validation

        [HttpGet]
        public Task SignOutUser() => HttpContext.SignOutAsync(); // BAD: GET logout

        [HttpPost]
        public Task LogoutPost() => HttpContext.SignOutAsync(); // BAD: POST without validation

        [AutoValidateAntiforgeryToken]
        public Task LogoutAuto() => HttpContext.SignOutAsync(); // BAD: GET is not validated

        [HttpPost]
        [AutoValidateAntiforgeryToken]
        public Task LogoutAutoPost() => HttpContext.SignOutAsync(); // GOOD: POST is validated

        [HttpPost]
        [HttpGet]
        [AutoValidateAntiforgeryToken]
        public Task LogoutAutoMixed() => HttpContext.SignOutAsync(); // BAD: GET is not validated

        [HttpPost]
        [HttpHead]
        [AutoValidateAntiforgeryToken]
        public Task LogoutAutoHead() => HttpContext.SignOutAsync(); // BAD: HEAD is not validated

        [HttpPost]
        [HttpPut]
        [AutoValidateAntiforgeryToken]
        public Task LogoutAutoUnsafeVerbs() => HttpContext.SignOutAsync(); // GOOD: both verbs are validated

        [ValidateAntiForgeryToken]
        public Task LogoutValidated() => HttpContext.SignOutAsync(); // GOOD: all verbs are validated

        [HttpGet]
        [ValidateAntiForgeryToken]
        public Task LogoutValidatedGet() => HttpContext.SignOutAsync(); // GOOD: explicit validation applies to GET

        public async Task LogoutManual()
        {
            await antiforgery.ValidateRequestAsync(HttpContext);
            await HttpContext.SignOutAsync(); // GOOD: manual validation
        }

        public async Task LogoutManualHelper()
        {
            await ValidateRequest();
            await HttpContext.SignOutAsync(); // GOOD: validation in helper
        }

        public Task LogoutHelper() => EndSession(); // BAD: sign-out in helper

        public Task LogoutWithManager() => signInManager.SignOutAsync(); // BAD: Identity sign-out

        public IActionResult LogoutWithResult() => SignOut(); // BAD: MVC sign-out result

        public IActionResult LogoutStoredResult()
        {
            var result = SignOut();
            return result; // BAD: returns the MVC sign-out result
        }

        public IActionResult LogoutDiscardedResult()
        {
            SignOut();
            return null; // GOOD: the sign-out result is not executed
        }

        public Task UpdateProfile() => HttpContext.SignOutAsync(); // GOOD: not a logout action

        public Task LogoutPreview() => Task.CompletedTask; // GOOD: does not sign out

        [NonAction]
        public Task LogoutInternal() => HttpContext.SignOutAsync(); // GOOD: not an action

        private Task ValidateRequest() => antiforgery.ValidateRequestAsync(HttpContext);

        private Task EndSession() => HttpContext.SignOutAsync();
    }

    public class TestUser { }

    [ValidateAntiForgeryToken]
    public abstract class ProtectedController : Controller { }

    public class InheritedController : ProtectedController
    {
        public Task LogoutInherited() => HttpContext.SignOutAsync(); // GOOD: inherited controller filter

        [IgnoreAntiforgeryToken]
        public Task LogoutIgnored() => HttpContext.SignOutAsync(); // BAD: action opts out
    }

    [IgnoreAntiforgeryToken]
    public class IgnoredController : Controller
    {
        [ValidateAntiForgeryToken]
        public Task LogoutExplicitlyValidated() => HttpContext.SignOutAsync(); // GOOD: action overrides controller
    }

    [AutoValidateAntiforgeryToken]
    public class AutoController : Controller
    {
        [HttpPost]
        public Task LogoutPost() => HttpContext.SignOutAsync(); // GOOD: inherited auto-validation on POST

        [HttpGet]
        public Task LogoutGet() => HttpContext.SignOutAsync(); // BAD: inherited auto-validation skips GET
    }

    public abstract class ValidatedMethodController : Controller
    {
        [ValidateAntiForgeryToken]
        public virtual Task LogoutOverride() => HttpContext.SignOutAsync();
    }

    public class IgnoreOverrideController : ValidatedMethodController
    {
        [IgnoreAntiforgeryToken]
        public override Task LogoutOverride() => HttpContext.SignOutAsync(); // BAD: override opts out
    }

    public abstract class IgnoredMethodController : Controller
    {
        [IgnoreAntiforgeryToken]
        public virtual Task LogoutOverride() => HttpContext.SignOutAsync();
    }

    public class ValidateOverrideController : IgnoredMethodController
    {
        [ValidateAntiForgeryToken]
        public override Task LogoutOverride() => HttpContext.SignOutAsync(); // GOOD: override validates
    }
}
