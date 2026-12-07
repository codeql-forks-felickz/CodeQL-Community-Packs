using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Cors.Infrastructure;
using Microsoft.AspNetCore.Mvc;
using System;
using Microsoft.Extensions.DependencyInjection;

public class Startup {
  public void ConfigureServices(string[] args) {
    var builder = WebApplication.CreateBuilder(args);
    var MyAllowSpecificOrigins = "_myAllowSpecificOrigins";

    builder.Services.AddCors(options => {
      options.AddPolicy(MyAllowSpecificOrigins,
        policy => {
          policy.SetIsOriginAllowed(test => true).AllowCredentials().AllowAnyHeader().AllowAnyMethod();
        });
    });

    var app = builder.Build();

    app.MapGet("/", () => "Hello World!");
    app.UseCors(MyAllowSpecificOrigins);

    app.Run();
  }

  public void ActivePolicy() {
    var options = new CorsOptions();
    options.AddPolicy("Active",
      builder => builder.SetIsOriginAllowed(origin => true)
        .AllowCredentials());
    CorsMiddlewareExtensions.UseCors(null, "Active");
  }

  public void DefaultPolicy() {
    var options = new CorsOptions();
    options.AddDefaultPolicy(builder =>
      builder.SetIsOriginAllowed(origin => true)
        .AllowCredentials());
  }

  public CorsPolicy SeparateStatements() {
    var builder = new CorsPolicyBuilder();
    builder.AllowAnyOrigin();
    builder.AllowCredentials();
    return builder.Build();
  }

  public CorsPolicy ReassignedBuilder() {
    CorsPolicyBuilder builder = new CorsPolicyBuilder("https://old.example.com");
    builder = new CorsPolicyBuilder();
    builder.AllowAnyOrigin();
    builder.AllowCredentials();
    return builder.Build();
  }

  public CorsPolicy DifferentBuilderAfterReassignment() {
    var builder = new CorsPolicyBuilder().AllowAnyOrigin();
    builder = new CorsPolicyBuilder("https://app.example.com");
    builder.AllowCredentials();
    return builder.Build();
  }

  public CorsPolicy TrustedOrigins() {
    var builder = new CorsPolicyBuilder();
    builder.AllowAnyOrigin();
    builder.WithOrigins("https://app.example.com");
    builder.AllowCredentials();
    return builder.Build();
  }

  public CorsPolicy PublicApi() {
    var builder = new CorsPolicyBuilder();
    builder.AllowAnyOrigin().AllowAnyMethod();
    return builder.Build();
  }

  public void ValidatedOrigin() {
    var options = new CorsOptions();
    options.AddDefaultPolicy(builder =>
      builder.SetIsOriginAllowed(origin => origin == "https://app.example.com")
        .AllowCredentials());
  }

  public CorsPolicy NonReturningOriginPredicate() {
    var builder = new CorsPolicyBuilder();
    builder.SetIsOriginAllowed(DenyOrigin);
    builder.AllowCredentials();
    return builder.Build();
  }

  private static bool DenyOrigin(string origin) {
    throw new Exception();
  }

  public CorsPolicy CredentialsDisabled() {
    var builder = new CorsPolicyBuilder();
    builder.AllowAnyOrigin().AllowCredentials();
    builder.DisallowCredentials();
    return builder.Build();
  }

  public CorsPolicy RestrictedOrigin() {
    var builder = new CorsPolicyBuilder();
    builder.SetIsOriginAllowed(origin => true);
    builder.SetIsOriginAllowed(origin => origin == "https://app.example.com");
    builder.AllowCredentials();
    return builder.Build();
  }

  public CorsPolicy WildcardWithOrigins() {
    var builder = new CorsPolicyBuilder();
    builder.AllowAnyOrigin();
    builder.WithOrigins("*");
    builder.AllowCredentials();
    return builder.Build();
  }

  public CorsPolicy NullWithOrigins() {
    var builder = new CorsPolicyBuilder();
    builder.AllowAnyOrigin();
    builder.WithOrigins("null");
    builder.AllowCredentials();
    return builder.Build();
  }

  public CorsPolicy NullOriginPredicate() {
    var builder = new CorsPolicyBuilder();
    builder.SetIsOriginAllowed(origin => true);
    builder.SetIsOriginAllowed(origin => origin == "null");
    builder.AllowCredentials();
    return builder.Build();
  }

  public CorsPolicy ConditionalOriginOverride(bool restrictOrigin) {
    var builder = new CorsPolicyBuilder();
    builder.SetIsOriginAllowed(origin => true);
    if (restrictOrigin) {
      builder.SetIsOriginAllowed(origin => origin == "https://app.example.com");
    }
    builder.AllowCredentials();
    return builder.Build();
  }

  public CorsPolicy ConditionalCredentialsOverride(bool disableCredentials) {
    var builder = new CorsPolicyBuilder().AllowAnyOrigin();
    builder.AllowCredentials();
    if (disableCredentials) {
      builder.DisallowCredentials();
    }
    return builder.Build();
  }

  public void DifferentBuilders() {
    var anyOrigin = new CorsPolicyBuilder().AllowAnyOrigin();
    var trusted = new CorsPolicyBuilder("https://app.example.com").AllowCredentials();
  }

  public void UnusedPolicy() {
    var options = new CorsOptions();
    options.AddPolicy("Unused",
      builder => builder.AllowAnyOrigin().AllowCredentials());
  }
}