namespace Microsoft.AspNetCore.Http
{
    public interface IRequestCookieCollection
    {
        string this[string key] { get; }
    }

    public abstract class HttpRequest
    {
        public abstract IRequestCookieCollection Cookies { get; }
    }
}

namespace Microsoft.AspNetCore.Mvc.RazorPages
{
    public abstract class PageModel
    {
        public Microsoft.AspNetCore.Http.HttpRequest Request => null;
    }
}
