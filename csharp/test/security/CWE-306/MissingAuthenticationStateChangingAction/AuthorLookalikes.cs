// Names and filters that resemble authentication but do not authenticate the caller.
using System;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.Extensions.DependencyInjection;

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
    public class CustomAuthorizeAttribute : AuthorizeAttribute
    {
        public CustomAuthorizeAttribute() { }
        public CustomAuthorizeAttribute(string policy) : base(policy) { }
    }

    [AttributeUsage(AttributeTargets.Class, Inherited = false)]
    public class LocalAuthorizeAttribute : AuthorizeAttribute { }

    public class AuditAuthorizeAttribute : AuthorizeAttribute
    {
        public AuditAuthorizeAttribute(string label) { }
    }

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

        private readonly AuthDbContext db = new AuthDbContext();

        [HttpPost]
        public IActionResult SaveCatalog() // $ Alert[cs/web/missing-authentication-state-changing-action]
        {
            db.AuthenticationEvents.Save("fixed item");
            return Ok(null);
        }
    }

    public class AuthDbContext
    {
        public AuthorStore AuthenticationEvents { get; } = new AuthorStore();
    }

    public class DetachedFilters
    {
        public void AddFilters()
        {
            var filters = new FilterCollection();
            filters.Add(new Microsoft.AspNetCore.Mvc.Authorization.AuthorizeFilter());
            filters.Add<Microsoft.AspNetCore.Mvc.Authorization.AuthorizeFilter>();
        }
    }

    public class PolicySetup
    {
        private const string MemberPolicy = "Member";

        public void ConfigureServices(IServiceCollection services)
        {
            var display = new AuthorizationPolicyBuilder().RequireAssertion(_ => true).Build();
            var authenticated = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build();
            services.AddAuthorization(options =>
            {
                options.AddPolicy("Display", display);
                options.AddPolicy(MemberPolicy, display);
                options.AddPolicy(MemberPolicy, authenticated);
                options.AddPolicy("Updated", authenticated);
            });
            services.Configure<AuthorizationOptions>(o => o.AddPolicy("Extra", authenticated));
            services.PostConfigure<AuthorizationOptions>(o => o.AddPolicy("Updated", display));
            services.AddControllers(options =>
                options.Filters.Add(new Microsoft.AspNetCore.Mvc.Authorization.AuthorizeFilter(display)));
        }
    }

    public class PolicyController : Controller
    {
        [Authorize(Policy = "Display")]
        [HttpPost]
        public IActionResult SaveDisplay() => Ok(null); // $ Alert[cs/web/missing-authentication-state-changing-action]

        [Authorize(Policy = "Member")]
        [HttpPost]
        public IActionResult SaveMember() => Ok(null);

        [Authorize(Roles = "Viewer")]
        [HttpPost]
        public IActionResult SaveForRole() => Ok(null); // $ Alert[cs/web/missing-authentication-state-changing-action]

        [Authorize]
        [HttpPost]
        public IActionResult SaveForMember() => Ok(null);

        [AuditAuthorize("audit label")]
        [HttpPost]
        public IActionResult SaveWithAudit() => Ok(null);

        [Authorize(Policy = "Extra")]
        [HttpPost]
        public IActionResult SaveExtra() => Ok(null);

        [Authorize(Policy = "Updated")]
        [HttpPost]
        public IActionResult SaveUpdated() => Ok(null); // $ Alert[cs/web/missing-authentication-state-changing-action]

        [Authorize(Policy = " \t", Roles = null)]
        [HttpPost]
        public IActionResult SaveWithDefaultPolicy() => Ok(null);

        [Authorize("")]
        [HttpPost]
        public IActionResult SaveWithEmptyPolicy() => Ok(null);
    }

    public abstract class CatalogActions : Controller
    {
        [HttpPost]
        public IActionResult SaveCatalogItem() => Ok(null);
    }

    [Authorize]
    public class CatalogController : CatalogActions { }

    public abstract class SharedActions : Controller
    {
        [HttpPost]
        public IActionResult SaveSharedItem() => Ok(null); // $ Alert[cs/web/missing-authentication-state-changing-action]
    }

    [Authorize]
    public class PrivateItemsController : SharedActions { }

    public class PublicItemsController : SharedActions { }

    [LocalAuthorize]
    public abstract class LocalActions : Controller
    {
        [HttpPost]
        public IActionResult SaveLocal() => Ok(null); // $ Alert[cs/web/missing-authentication-state-changing-action]
    }

    public class DerivedLocalController : LocalActions { }

    public class DetachedPolicyOptions
    {
        public void CreateOptions()
        {
            var options = new AuthorizationOptions();
            options.DefaultPolicy = new AuthorizationPolicyBuilder().RequireAssertion(_ => true).Build();
        }
    }
}
