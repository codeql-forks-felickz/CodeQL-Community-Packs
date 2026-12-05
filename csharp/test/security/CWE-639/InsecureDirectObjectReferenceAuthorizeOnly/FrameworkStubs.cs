using System;
using System.Security.Principal;
using System.Threading.Tasks;

namespace Microsoft.AspNetCore.Authorization
{
    [AttributeUsage(AttributeTargets.Class | AttributeTargets.Method, AllowMultiple = true, Inherited = true)]
    public class AuthorizeAttribute : Attribute
    {
        public AuthorizeAttribute() { }
        public AuthorizeAttribute(string policy) { Policy = policy; }
        public string Policy { get; set; }
        public string Roles { get; set; }
        public string AuthenticationSchemes { get; set; }
    }

    [AttributeUsage(AttributeTargets.Class | AttributeTargets.Method, Inherited = true)]
    public class AllowAnonymousAttribute : Attribute { }

    public class AuthorizationResult
    {
        public bool Succeeded { get; }
    }

    public interface IAuthorizationService
    {
        Task<AuthorizationResult> AuthorizeAsync(IPrincipal user, object resource, string policy);
    }
}

namespace Microsoft.AspNetCore.Mvc
{
    public interface IActionResult { }

    [AttributeUsage(AttributeTargets.Class | AttributeTargets.Method)]
    public class RouteAttribute : Attribute
    {
        public RouteAttribute(string template) { }
    }

    public class HttpGetAttribute : Attribute { }
    public class HttpPutAttribute : Attribute { }
    public class HttpPatchAttribute : Attribute { }
    public class HttpDeleteAttribute : Attribute { }
    public class NonActionAttribute : Attribute { }

    public abstract class ControllerBase
    {
        public IPrincipal User { get; }
        public IActionResult Ok() => null;
        public IActionResult Forbid() => null;
    }

    public abstract class Controller : ControllerBase { }
}

namespace CoreWCF
{
    [AttributeUsage(AttributeTargets.Class | AttributeTargets.Interface)]
    public class ServiceContractAttribute : Attribute { }

    [AttributeUsage(AttributeTargets.Method)]
    public class OperationContractAttribute : Attribute { }

    public class OperationContext
    {
        public static OperationContext Current { get; }
    }
}

namespace CoreWCF.Configuration
{
    public interface IServiceBuilder
    {
        IServiceBuilder AddService<TService>() where TService : class;
        IServiceBuilder AddService(Type service);
    }
}

namespace System.ServiceModel
{
    [AttributeUsage(AttributeTargets.Class | AttributeTargets.Interface)]
    public class ServiceContractAttribute : Attribute { }

    [AttributeUsage(AttributeTargets.Method)]
    public class OperationContractAttribute : Attribute { }
}

namespace System.Web.Mvc
{
    [AttributeUsage(AttributeTargets.Class | AttributeTargets.Method)]
    public class AuthorizeAttribute : Attribute { }
}
