using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.Hosting;

class Startup
{
    public void ConfigureBad(IApplicationBuilder app)
    {
        app.UseDeveloperExceptionPage();
    }

    public void ConfigureGood(IApplicationBuilder app, IHostEnvironment environment)
    {
        if (environment.IsDevelopment())
            app.UseDeveloperExceptionPage();
        else
            app.UseExceptionHandler("/error");
    }
}
