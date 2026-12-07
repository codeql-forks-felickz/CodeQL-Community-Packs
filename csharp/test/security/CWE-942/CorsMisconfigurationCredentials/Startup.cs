using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Cors.Infrastructure;

namespace CorsApp
{
    public class Startup
    {
        public void ActivePolicy()
        {
            var options = new CorsOptions();
            options.AddPolicy("Active",
                builder => builder.AllowAnyOrigin()
                    .AllowCredentials());
            CorsMiddlewareExtensions.UseCors(null, "Active");
        }

        public void DefaultPolicy()
        {
            var options = new CorsOptions();
            options.AddDefaultPolicy(builder =>
                builder.SetIsOriginAllowed(origin => true)
                    .AllowCredentials());
        }

        public CorsPolicy SeparateStatements()
        {
            var builder = new CorsPolicyBuilder();
            builder.AllowAnyOrigin();
            builder.AllowCredentials();
            return builder.Build();
        }

        public CorsPolicy ReassignedBuilder()
        {
            CorsPolicyBuilder builder = new CorsPolicyBuilder("https://old.example.com");
            builder = new CorsPolicyBuilder();
            builder.AllowAnyOrigin();
            builder.AllowCredentials();
            return builder.Build();
        }

        public CorsPolicy DifferentBuilderAfterReassignment()
        {
            var builder = new CorsPolicyBuilder().AllowAnyOrigin();
            builder = new CorsPolicyBuilder("https://app.example.com");
            builder.AllowCredentials();
            return builder.Build();
        }

        public void TrustedOrigins()
        {
            var options = new CorsOptions();
            options.AddPolicy("Trusted",
                builder => builder.WithOrigins("https://app.example.com")
                    .AllowCredentials());
            CorsMiddlewareExtensions.UseCors(null, "Trusted");
        }

        public void PublicApi()
        {
            var options = new CorsOptions();
            options.AddPolicy("Public",
                builder => builder.AllowAnyOrigin().AllowAnyMethod());
            CorsMiddlewareExtensions.UseCors(null, "Public");
        }

        public void ValidatedOrigin()
        {
            var options = new CorsOptions();
            options.AddDefaultPolicy(builder =>
                builder.SetIsOriginAllowed(origin => origin == "https://app.example.com")
                    .AllowCredentials());
        }

        public CorsPolicy CredentialsDisabled()
        {
            var builder = new CorsPolicyBuilder();
            builder.AllowAnyOrigin().AllowCredentials();
            builder.DisallowCredentials();
            return builder.Build();
        }

        public CorsPolicy RestrictedOrigin()
        {
            var builder = new CorsPolicyBuilder();
            builder.SetIsOriginAllowed(origin => true);
            builder.SetIsOriginAllowed(origin => origin == "https://app.example.com");
            builder.AllowCredentials();
            return builder.Build();
        }

        public CorsPolicy ConditionalCredentialsOverride(bool disableCredentials)
        {
            var builder = new CorsPolicyBuilder().AllowAnyOrigin();
            builder.AllowCredentials();
            if (disableCredentials)
            {
                builder.DisallowCredentials();
            }
            return builder.Build();
        }

        public void DifferentBuilders()
        {
            var anyOrigin = new CorsPolicyBuilder().AllowAnyOrigin();
            var trusted = new CorsPolicyBuilder("https://app.example.com").AllowCredentials();
        }

        public void UnusedPolicy()
        {
            var options = new CorsOptions();
            options.AddPolicy("Unused",
                builder => builder.AllowAnyOrigin().AllowCredentials());
        }
    }
}
