namespace System.Web
{
    public class HttpResponse
    {
        public void Write(string value) { }
    }

    public class HttpContext { }

    public interface IHttpHandler
    {
        bool IsReusable { get; }
        void ProcessRequest(HttpContext context);
    }

    public class HttpApplication { }
}

namespace System.Web.UI
{
    public class Control
    {
        public System.Web.HttpResponse Response => null;
    }

    public class Page : Control { }
}

namespace System.Web.Services
{
    public class WebService { }
    public class WebMethodAttribute : System.Attribute { }
}

namespace System.Web.Mvc
{
    public abstract class Controller { }
}

namespace System.Web.Http
{
    public abstract class ApiController { }
}

namespace Microsoft.AspNetCore.Mvc
{
    public interface IActionResult { }

    public class ObjectResult : IActionResult
    {
        public ObjectResult(object value) { }
    }

    public abstract class ControllerBase
    {
        public virtual IActionResult Ok(object value) => null;
        public virtual IActionResult StatusCode(int statusCode, object value) => null;
        public virtual IActionResult StatusCode(int statusCode) => null;
        public virtual IActionResult Content(string content) => null;
    }

    public abstract class Controller : ControllerBase
    {
        public virtual IActionResult Json(object data) => null;
    }
}

namespace Microsoft.AspNetCore.Mvc.Razor
{
    public abstract class RazorPageBase
    {
        public void Write(object value) { }
    }

    public abstract class RazorPage<T> : RazorPageBase
    {
        public T Model => default(T);
    }
}

namespace Newtonsoft.Json.Linq
{
    public class JProperty
    {
        public JProperty(string name, object value) { }
    }

    public class JObject
    {
        public JObject(params object[] values) { }
    }
}

namespace System.Text.Json.Nodes
{
    public struct JsonNodeOptions { }

    public abstract class JsonNode
    {
        public static implicit operator JsonNode(string value) => null;
    }

    public sealed class JsonArray : JsonNode
    {
        public JsonArray(params JsonNode[] values) { }
    }

    public abstract class JsonValue : JsonNode
    {
        public static JsonValue Create<T>(T value, JsonNodeOptions? options = null) => null;
    }
}
