using System;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Hosting;

namespace DiagnosticsTests
{
    public class MiddlewareScenarios
    {
        public void Unconditional(IApplicationBuilder app)
        {
            app.UseDeveloperExceptionPage(); // BAD
            app.UseDatabaseErrorPage(); // BAD
        }

        public void DevelopmentOnly(IApplicationBuilder app, IWebHostEnvironment env)
        {
            if (env.IsDevelopment())
            {
                app.UseDeveloperExceptionPage(); // GOOD
                app.UseDatabaseErrorPage(); // GOOD
            }
            else
                app.UseExceptionHandler("/error");
        }

        public void NegatedDevelopment(IApplicationBuilder app, IWebHostEnvironment env)
        {
            if (!env.IsDevelopment())
                app.UseExceptionHandler("/error");
            else
                app.UseDeveloperExceptionPage(); // GOOD
        }

        public void DevelopmentEarlyReturn(IApplicationBuilder app, IWebHostEnvironment env)
        {
            if (!env.IsEnvironment("Development"))
                return;
            app.UseDeveloperExceptionPage(); // GOOD
        }

        public void NameComparison(IApplicationBuilder app, IWebHostEnvironment env)
        {
            if (env.EnvironmentName == "Development")
                app.UseDeveloperExceptionPage(); // GOOD
            if (env.EnvironmentName != "Production")
                app.UseDatabaseErrorPage(); // GOOD
            if (env.EnvironmentName != "Staging")
                app.UseDeveloperExceptionPage(); // BAD
        }

        public void ProductionChecks(IApplicationBuilder app, IWebHostEnvironment env)
        {
            if (!env.IsProduction())
                app.UseDeveloperExceptionPage(); // GOOD
            if (env.IsProduction())
                app.UseDeveloperExceptionPage(); // BAD
            if (env.IsEnvironment("Staging"))
                app.UseDatabaseErrorPage(); // BAD
            if (!env.IsStaging())
                app.UseDeveloperExceptionPage(); // BAD
            if (!env.IsEnvironment("Staging"))
                app.UseDeveloperExceptionPage(); // BAD
        }

        public void WrongBranch(IApplicationBuilder app, IWebHostEnvironment env)
        {
            if (env.IsDevelopment())
                return;
            app.UseDeveloperExceptionPage(); // BAD
        }

        public void UnrelatedCondition(IApplicationBuilder app, IWebHostEnvironment env, bool enabled)
        {
            if (enabled)
                app.UseDeveloperExceptionPage(); // BAD
            if (enabled && env.IsDevelopment())
                app.UseDatabaseErrorPage(); // GOOD
        }

        public void LocalVariable(IApplicationBuilder app, IWebHostEnvironment env)
        {
            var isDevelopment = env.IsDevelopment();
            if (isDevelopment)
                app.UseDeveloperExceptionPage(); // GOOD
        }

        public void GuardedHelper(IApplicationBuilder app, IWebHostEnvironment env)
        {
            if (env.IsDevelopment())
                PrivateHelper(app);
        }

        private void PrivateHelper(IApplicationBuilder app)
        {
            app.UseDeveloperExceptionPage(); // GOOD
        }

        public void MixedHelper(IApplicationBuilder app, IWebHostEnvironment env)
        {
            if (env.IsDevelopment())
                MixedCalls(app);
            MixedCalls(app);
        }

        private void MixedCalls(IApplicationBuilder app)
        {
            app.UseDeveloperExceptionPage(); // BAD
        }

        public void GuardedPublicHelper(IApplicationBuilder app, IWebHostEnvironment env)
        {
            if (env.IsDevelopment())
                PublicHelper(app);
        }

        public void PublicHelper(IApplicationBuilder app)
        {
            app.UseDeveloperExceptionPage(); // BAD: callable without the guarded caller
        }

        public void GuardedDelegate(IApplicationBuilder app, IWebHostEnvironment env)
        {
            if (env.IsDevelopment())
                DelegateHelper(app);
            Action<IApplicationBuilder> callback = DelegateHelper;
            callback(app);
        }

        private void DelegateHelper(IApplicationBuilder app)
        {
            app.UseDeveloperExceptionPage(); // BAD: also callable through the delegate
        }
    }

    namespace ExplicitMethodCall
    {
        public class Startup
        {
            public void Configure(IApplicationBuilder app)
            {
                ConfigureDevelopment(app);
            }

            public void ConfigureDevelopment(IApplicationBuilder app)
            {
                app.UseDeveloperExceptionPage(); // BAD: explicitly called without an environment check
            }
        }
    }

    namespace GuardedMethodCall
    {
        public class Startup
        {
            public void Configure(IApplicationBuilder app, IWebHostEnvironment env)
            {
                if (env.IsDevelopment())
                    ConfigureDevelopment(app);
            }

            public void ConfigureDevelopment(IApplicationBuilder app)
            {
                app.UseDeveloperExceptionPage(); // GOOD
            }
        }
    }

    namespace ExplicitGenericRegistration
    {
        public class StartupDevelopment
        {
            public void Configure(IApplicationBuilder app)
            {
                app.UseDeveloperExceptionPage(); // BAD: explicitly registered in every environment
            }
        }

        public class Host
        {
            public void Configure(IWebHostBuilder builder)
            {
                builder.UseStartup<StartupDevelopment>();
            }
        }
    }

    namespace ExplicitTypeRegistration
    {
        public class StartupDevelopment
        {
            public void Configure(IApplicationBuilder app)
            {
                app.UseDeveloperExceptionPage(); // BAD: explicitly registered in every environment
            }
        }

        public class Host
        {
            public void Configure(IWebHostBuilder builder)
            {
                builder.UseStartup(typeof(StartupDevelopment));
            }
        }
    }

    namespace DirectStartupCall
    {
        public class StartupDevelopment
        {
            public void Configure(IApplicationBuilder app)
            {
                app.UseDeveloperExceptionPage(); // BAD: explicitly called without an environment check
            }
        }

        public class Host
        {
            public void Configure(IApplicationBuilder app)
            {
                new StartupDevelopment().Configure(app);
            }
        }
    }

    namespace GuardedStartupRegistration
    {
        public class StartupDevelopment
        {
            public void Configure(IApplicationBuilder app)
            {
                app.UseDeveloperExceptionPage(); // GOOD
            }
        }

        public class Host
        {
            public void Configure(IWebHostBuilder builder, IWebHostEnvironment env)
            {
                if (env.IsDevelopment())
                    builder.UseStartup<StartupDevelopment>();
            }
        }
    }

    public class StartupDevelopment
    {
        public void Configure(IApplicationBuilder app)
        {
            app.UseDeveloperExceptionPage(); // GOOD
        }
    }

    public class ConventionalStartup
    {
        public void ConfigureDevelopment(IApplicationBuilder app)
        {
            app.UseDeveloperExceptionPage(); // GOOD
        }
    }

    public class FeatureFlags
    {
        public bool IsDevelopment() => false;
        public string EnvironmentName => "Development";
    }

    public class UnrelatedEnvironment
    {
        public void Configure(IApplicationBuilder app, FeatureFlags flags)
        {
            if (flags.IsDevelopment())
                app.UseDeveloperExceptionPage(); // BAD
            if (flags.EnvironmentName != "Production")
                app.UseDeveloperExceptionPage(); // BAD
        }
    }
}
