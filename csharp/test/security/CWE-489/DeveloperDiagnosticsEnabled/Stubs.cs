namespace System.Web
{
    public class HttpRequest
    {
        public string this[string key] => null;
        public bool IsLocal => false;
    }

    public class TraceContext
    {
        public bool IsEnabled { get; set; }
    }
}

namespace System.Web.UI
{
    public class Page
    {
        public System.Web.HttpRequest Request => null;
        public System.Web.TraceContext Trace => null;
    }
}

namespace Microsoft.Extensions.Hosting
{
    public interface IHostEnvironment
    {
        string EnvironmentName { get; }
    }

    public static class HostingEnvironmentExtensions
    {
        public static bool IsDevelopment(this IHostEnvironment env) => false;
        public static bool IsProduction(this IHostEnvironment env) => false;
        public static bool IsStaging(this IHostEnvironment env) => false;
        public static bool IsEnvironment(this IHostEnvironment env, string name) => false;
    }
}

namespace Microsoft.AspNetCore.Hosting
{
    public interface IWebHostEnvironment : Microsoft.Extensions.Hosting.IHostEnvironment { }

    public interface IWebHostBuilder { }

    public static class WebHostBuilderExtensions
    {
        public static IWebHostBuilder UseStartup<TStartup>(this IWebHostBuilder builder) => builder;
        public static IWebHostBuilder UseStartup(this IWebHostBuilder builder, System.Type startupType) => builder;
    }
}

namespace Microsoft.AspNetCore.Builder
{
    public interface IApplicationBuilder { }

    public static class DeveloperExceptionPageExtensions
    {
        public static IApplicationBuilder UseDeveloperExceptionPage(this IApplicationBuilder app) => app;
    }

    public static class DatabaseErrorPageExtensions
    {
        public static IApplicationBuilder UseDatabaseErrorPage(this IApplicationBuilder app) => app;
    }

    public static class ExceptionHandlerExtensions
    {
        public static IApplicationBuilder UseExceptionHandler(this IApplicationBuilder app, string path) => app;
    }
}
