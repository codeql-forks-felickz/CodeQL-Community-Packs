using System;
using System.Threading.Tasks;

namespace Microsoft.AspNetCore.Http
{
    public class HttpContext { }
}

namespace Microsoft.AspNetCore.Mvc
{
    public interface IActionResult { }

    public class SignOutResult : IActionResult { }

    public abstract class ControllerBase
    {
        public Microsoft.AspNetCore.Http.HttpContext HttpContext { get; }

        [NonAction]
        public SignOutResult SignOut() => null;
    }

    public abstract class Controller : ControllerBase { }

    [AttributeUsage(AttributeTargets.Method, AllowMultiple = true)]
    public sealed class HttpGetAttribute : Attribute { }

    [AttributeUsage(AttributeTargets.Method, AllowMultiple = true)]
    public sealed class HttpPostAttribute : Attribute { }

    [AttributeUsage(AttributeTargets.Method, AllowMultiple = true)]
    public sealed class HttpHeadAttribute : Attribute { }

    [AttributeUsage(AttributeTargets.Method, AllowMultiple = true)]
    public sealed class HttpPutAttribute : Attribute { }

    [AttributeUsage(AttributeTargets.Class | AttributeTargets.Method)]
    public sealed class AutoValidateAntiforgeryTokenAttribute : Attribute { }

    [AttributeUsage(AttributeTargets.Class | AttributeTargets.Method)]
    public sealed class ValidateAntiForgeryTokenAttribute : Attribute { }

    [AttributeUsage(AttributeTargets.Class | AttributeTargets.Method)]
    public sealed class IgnoreAntiforgeryTokenAttribute : Attribute { }

    [AttributeUsage(AttributeTargets.Method)]
    public sealed class NonActionAttribute : Attribute { }
}

namespace Microsoft.AspNetCore.Authentication
{
    public static class AuthenticationHttpContextExtensions
    {
        public static Task SignOutAsync(this Microsoft.AspNetCore.Http.HttpContext context) => null;
    }
}

namespace Microsoft.AspNetCore.Antiforgery
{
    public interface IAntiforgery
    {
        Task ValidateRequestAsync(Microsoft.AspNetCore.Http.HttpContext context);
    }
}

namespace Microsoft.AspNetCore.Identity
{
    public class SignInManager<TUser> where TUser : class
    {
        public Task SignOutAsync() => null;
    }
}
