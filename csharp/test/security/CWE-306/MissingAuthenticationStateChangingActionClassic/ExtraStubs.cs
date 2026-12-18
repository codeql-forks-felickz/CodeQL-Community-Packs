// Small additions to the shared System.Web stubs: attributes that the stubs do not declare.
using System;

namespace System.Web.Mvc
{
    [AttributeUsage(AttributeTargets.Class | AttributeTargets.Method, AllowMultiple = true)]
    public class AuthorizeAttribute : FilterAttribute, IAuthorizationFilter
    {
        protected virtual bool AuthorizeCore(System.Web.HttpContextBase context) => throw null;
    }

    [AttributeUsage(AttributeTargets.Class | AttributeTargets.Method)]
    public class AllowAnonymousAttribute : Attribute { }

    [AttributeUsage(AttributeTargets.Class | AttributeTargets.Method)]
    public class OverrideAuthorizationAttribute : Attribute { }

    public class HttpGetAttribute : ActionMethodSelectorAttribute { }
    public class HttpPutAttribute : ActionMethodSelectorAttribute { }
    public class HttpDeleteAttribute : ActionMethodSelectorAttribute { }

    public class HttpNotFoundResult : ActionResult { }

    public class HttpStatusCodeResult : ActionResult
    {
        public HttpStatusCodeResult(int statusCode) { }
    }
}

namespace System.Web.Http
{
    [AttributeUsage(AttributeTargets.Class | AttributeTargets.Method, AllowMultiple = true)]
    public class AuthorizeAttribute : Attribute { }

    [AttributeUsage(AttributeTargets.Class | AttributeTargets.Method)]
    public class AllowAnonymousAttribute : Attribute { }

    public class HttpGetAttribute : Attribute { }
    public class HttpPostAttribute : Attribute { }

    public static class GlobalConfiguration
    {
        public static void Configure(Action<HttpConfiguration> configuration) { }
    }

    public class HttpConfiguration
    {
        public Filters.HttpFilterCollection Filters => null;
    }
}

namespace System.Web.Http.Filters
{
    public class HttpFilterCollection
    {
        public void Add(AuthorizeAttribute filter) { }
    }
}

namespace System.Security.Permissions
{
    [AttributeUsage(AttributeTargets.Class | AttributeTargets.Method)]
    public sealed class PrincipalPermissionAttribute : Attribute
    {
        public PrincipalPermissionAttribute(SecurityAction action) { }
        public bool Authenticated { get; set; }
        public bool Unrestricted { get; set; }
    }
}
