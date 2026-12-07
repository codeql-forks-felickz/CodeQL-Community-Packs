namespace Microsoft.AspNetCore.Cors.Infrastructure
{
    public class CorsPolicy { }

    public class CorsPolicyBuilder
    {
        public CorsPolicyBuilder(params string[] origins) { }
        public CorsPolicyBuilder AllowAnyOrigin() => this;
        public CorsPolicyBuilder AllowAnyMethod() => this;
        public CorsPolicyBuilder AllowAnyHeader() => this;
        public CorsPolicyBuilder AllowCredentials() => this;
        public CorsPolicyBuilder DisallowCredentials() => this;
        public CorsPolicyBuilder WithOrigins(params string[] origins) => this;
        public CorsPolicyBuilder SetIsOriginAllowed(System.Func<string, bool> isOriginAllowed) => this;
        public CorsPolicy Build() => null;
    }

    public class CorsOptions
    {
        public void AddPolicy(string name, System.Action<CorsPolicyBuilder> configurePolicy) { }
        public void AddDefaultPolicy(System.Action<CorsPolicyBuilder> configurePolicy) { }
    }
}

namespace Microsoft.AspNetCore.Builder
{
    public static class CorsMiddlewareExtensions
    {
        public static void UseCors(object app, string policyName) { }
    }
}
