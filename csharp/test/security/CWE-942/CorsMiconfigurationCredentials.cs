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
    builder.AllowCredentials(); // GOOD: Build rejects this configuration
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

  public CorsPolicy WildcardWithOrigins() { // GOOD: the list contains two wildcard entries
    var builder = new CorsPolicyBuilder();
    builder.AllowAnyOrigin();
    builder.WithOrigins("*");
    builder.AllowCredentials();
    return builder.Build();
  }

  public class ReviewRegressions {
    private static CorsPolicyBuilder CreateSafe(CorsPolicyBuilder ignored) =>
      new CorsPolicyBuilder("https://app.example.com");

    private static bool AlwaysTrue(string origin) => true;
    private const bool Accept = true;

    public CorsPolicy FactoryArgument() {
      var b = CreateSafe(new CorsPolicyBuilder().SetIsOriginAllowed(_ => true));
      b.AllowCredentials();
      return b.Build(); // GOOD: the factory returns a different builder
    }

    public CorsPolicy SameBranch(bool enabled) {
      if (enabled) {
        var b = new CorsPolicyBuilder();
        b.SetIsOriginAllowed(_ => true).AllowCredentials();
        b.DisallowCredentials();
        return b.Build(); // GOOD
      }
      return null;
    }

    public CorsPolicy SameBranchOriginOverride(bool enabled) {
      if (enabled) {
        var b = new CorsPolicyBuilder();
        b.AllowAnyOrigin().AllowCredentials();
        b.WithOrigins("https://app.example.com");
        return b.Build(); // GOOD
      }
      return null;
    }

    public CorsPolicy ConstantExpression() =>
      new CorsPolicyBuilder().SetIsOriginAllowed(_ => !false).AllowCredentials().Build(); // BAD

    public CorsPolicy ConstantField() =>
      new CorsPolicyBuilder().SetIsOriginAllowed(_ => Accept).AllowCredentials().Build(); // BAD

    public CorsPolicy HelperPredicate() =>
      new CorsPolicyBuilder().SetIsOriginAllowed(AlwaysTrue).AllowCredentials().Build(); // BAD

    public CorsPolicy CalledHelperPredicate() =>
      new CorsPolicyBuilder().SetIsOriginAllowed(origin => AlwaysTrue(origin)).AllowCredentials().Build(); // BAD

    public CorsPolicy RejectingThrow() =>
      new CorsPolicyBuilder().SetIsOriginAllowed(origin => {
        if (origin != "https://app.example.com") throw new Exception();
        return true;
      }).AllowCredentials().Build(); // GOOD

    public void DiscardedBuilder() {
      new CorsOptions().AddDefaultPolicy(b => {
        new CorsPolicyBuilder().SetIsOriginAllowed(_ => true).AllowCredentials(); // GOOD: discarded
      });
    }

    private static void Configure(CorsPolicyBuilder b) {
      b.SetIsOriginAllowed(_ => true).AllowCredentials(); // BAD: configures callback builder
    }

    private static void ConfigureNamed(CorsPolicyBuilder b) {
      b.SetIsOriginAllowed(_ => true).AllowCredentials(); // BAD
    }

    private static void ConfigureUnrelated(CorsPolicyBuilder b) {
      b.SetIsOriginAllowed(_ => true).AllowCredentials(); // GOOD: unrelated builder
    }

    private static void EnableCredentials(CorsPolicyBuilder b) {
      b.AllowCredentials();
    }

    public void SplitHelper() {
      new CorsOptions().AddDefaultPolicy(b => {
        b.SetIsOriginAllowed(_ => true); // BAD: credentials configured in helper
        EnableCredentials(b);
      });
    }

    public void DefaultHelper() {
      new CorsOptions().AddDefaultPolicy(b => Configure(b));
    }

    public void HelperOverridesCredentials() {
      new CorsOptions().AddDefaultPolicy(b => {
        ConfigureUnsafePair(b);
        b.DisallowCredentials();
      });
    }

    public void HelperOverridesOrigin() {
      new CorsOptions().AddDefaultPolicy(b => {
        ConfigureUnsafePair(b);
        b.SetIsOriginAllowed(origin => origin == "https://app.example.com");
      });
    }

    private static void ConfigureUnsafePair(CorsPolicyBuilder b) {
      b.SetIsOriginAllowed(_ => true).AllowCredentials();
    }

    public void DefaultAlias() {
      new CorsOptions().AddDefaultPolicy(b => {
        var alias = b;
        alias.SetIsOriginAllowed(_ => true).AllowCredentials(); // BAD
      });
    }

    public void ReassignedCallbackBuilder() {
      new CorsOptions().AddDefaultPolicy(b => {
        b = new CorsPolicyBuilder();
        b.SetIsOriginAllowed(_ => true).AllowCredentials(); // GOOD: the replacement builder is discarded
      });
    }

    private static void ConfigureReassigned(CorsPolicyBuilder b) {
      b = new CorsPolicyBuilder();
      b.SetIsOriginAllowed(_ => true).AllowCredentials(); // GOOD: the replacement builder is discarded
    }

    public void ReassignedHelperBuilder() {
      new CorsOptions().AddDefaultPolicy(b => ConfigureReassigned(b));
    }

    public void UnrelatedHelperBuilder() {
      new CorsOptions().AddDefaultPolicy(b => ConfigureUnrelated(new CorsPolicyBuilder())); // GOOD
    }

    public void NamedHelper() {
      new CorsOptions().AddPolicy("Helper", b => ConfigureNamed(b));
      CorsMiddlewareExtensions.UseCors(null, "Helper");
    }

    public CorsPolicy ConditionalBuild(bool enabled) {
      var b = new CorsPolicyBuilder();
      b.SetIsOriginAllowed(_ => true).AllowCredentials();
      if (enabled) return b.Build(); // BAD
      return null;
    }

    public CorsPolicy BuildBeforeOverride(bool enabled) {
      var b = new CorsPolicyBuilder();
      b.SetIsOriginAllowed(_ => true).AllowCredentials(); // BAD: one build precedes the override
      if (enabled) return b.Build();
      b.DisallowCredentials();
      return b.Build();
    }

    public CorsPolicy ExclusiveBranches(bool flag) {
      var b = new CorsPolicyBuilder();
      if (flag) b.SetIsOriginAllowed(_ => true);
      else b.AllowCredentials();
      return b.Build(); // GOOD
    }

    public CorsPolicy PredicateThenOrigins() =>
      new CorsPolicyBuilder().SetIsOriginAllowed(_ => true)
        .WithOrigins("https://app.example.com").AllowCredentials().Build(); // BAD

    public CorsPolicy WildcardThenPredicate() =>
      new CorsPolicyBuilder().AllowAnyOrigin()
        .SetIsOriginAllowed(origin => origin == "https://app.example.com")
          .AllowCredentials().Build(); // GOOD: Build rejects this configuration
  }

  public CorsPolicy NullWithOrigins() {
    var builder = new CorsPolicyBuilder();
    builder.AllowAnyOrigin();
    builder.WithOrigins("null"); // BAD: this policy accepts the null origin
    builder.AllowCredentials();
    return builder.Build();
  }

  public CorsPolicy NullOriginPredicate() {
    var builder = new CorsPolicyBuilder();
    builder.SetIsOriginAllowed(origin => true);
    builder.SetIsOriginAllowed(origin => origin == "null"); // BAD: the effective predicate allows null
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

  private static void EnableOrigin(CorsPolicyBuilder b) {
    b.SetIsOriginAllowed(_ => true);
  }

  public void SplitOriginHelper() {
    new CorsOptions().AddDefaultPolicy(b => {
      EnableOrigin(b);
      b.AllowCredentials(); // BAD: origin configured in helper
    });
  }

  private static void EnableThenDisable(CorsPolicyBuilder b) {
    b.AllowCredentials();
    b.DisallowCredentials();
  }

  public void SplitHelperDisabledInside() {
    new CorsOptions().AddDefaultPolicy(b => {
      b.SetIsOriginAllowed(_ => true);
      EnableThenDisable(b); // GOOD: the helper disables credentials
    });
  }

  private static void EnableBeforeOverride(CorsPolicyBuilder b) {
    b.AllowCredentials();
  }

  public void SplitHelperDisabledAfter() {
    new CorsOptions().AddDefaultPolicy(b => {
      b.SetIsOriginAllowed(_ => true);
      EnableBeforeOverride(b);
      b.DisallowCredentials(); // GOOD: the callback disables credentials
    });
  }

  private static void EnableOnlyOnElse(CorsPolicyBuilder b) {
    b.AllowCredentials();
  }

  public void SplitHelperExclusive(bool flag) {
    new CorsOptions().AddDefaultPolicy(b => {
      if (flag) b.SetIsOriginAllowed(_ => true);
      else EnableOnlyOnElse(b); // GOOD: the two settings are mutually exclusive
    });
  }

  private static void EnableOnOtherBuilder(CorsPolicyBuilder b) {
    b.AllowCredentials();
  }

  public void SplitHelperOtherBuilder() {
    new CorsOptions().AddDefaultPolicy(b => {
      b.SetIsOriginAllowed(_ => true);
      EnableOnOtherBuilder(new CorsPolicyBuilder()); // GOOD: not the callback builder
    });
  }

  private static void EnableNamedOrigin(CorsPolicyBuilder b) {
    b.SetIsOriginAllowed(_ => true);
  }

  private static void EnableNamedCredentials(CorsPolicyBuilder b) {
    b.AllowCredentials(); // BAD: both helpers configure the named policy
  }

  public void NamedSplitHelpers() {
    new CorsOptions().AddPolicy("Split", b => {
      EnableNamedOrigin(b);
      EnableNamedCredentials(b);
    });
    CorsMiddlewareExtensions.UseCors(null, "Split");
  }

  private static void EnableUnusedCredentials(CorsPolicyBuilder b) {
    b.AllowCredentials(); // GOOD: the named policy is unused
  }

  public void UnusedSplitHelper() {
    new CorsOptions().AddPolicy("UnusedSplit", b => {
      b.SetIsOriginAllowed(_ => true);
      EnableUnusedCredentials(b);
    });
  }

  private static void EnableBeforeBuild(CorsPolicyBuilder b) {
    b.AllowCredentials(); // BAD: one build precedes the callback override
  }

  private static void Observe(CorsPolicy policy) { }

  public void SplitBuildBeforeOverride(bool enabled) {
    new CorsOptions().AddDefaultPolicy(b => {
      b.SetIsOriginAllowed(_ => true);
      EnableBeforeBuild(b);
      if (enabled) Observe(b.Build());
      b.DisallowCredentials();
    });
  }

  private static void EnableConditionallyDisabled(CorsPolicyBuilder b, bool disable) {
    b.AllowCredentials(); // BAD: the override is conditional
    if (disable) b.DisallowCredentials();
  }

  public void SplitConditionalOverride(bool disable) {
    new CorsOptions().AddDefaultPolicy(b => {
      b.SetIsOriginAllowed(_ => true);
      EnableConditionallyDisabled(b, disable);
    });
  }

  private static void NestedOrigin(CorsPolicyBuilder b) => b.SetIsOriginAllowed(_ => true);
  private static void NestedCredentials(CorsPolicyBuilder b) => b.AllowCredentials();

  private static void NestedSettings(CorsPolicyBuilder b) {
    NestedOrigin(b);
    NestedCredentials(b);
  }

  public void NestedSplit() {
    new CorsOptions().AddDefaultPolicy(b => NestedSettings(b)); // BAD: not currently detected
  }

  public CorsPolicy FreshWildcardOrigins() =>
    new CorsPolicyBuilder().WithOrigins("*").AllowCredentials().Build(); // GOOD: Build rejects this configuration

  public CorsPolicy FreshWildcardStatements() {
    var b = new CorsPolicyBuilder();
    b.WithOrigins("*");
    b.AllowCredentials(); // GOOD: Build rejects this configuration
    return b.Build();
  }

  public CorsPolicy WildcardAndAlwaysTruePredicate() =>
    new CorsPolicyBuilder().AllowAnyOrigin().SetIsOriginAllowed(_ => true)
      .AllowCredentials().Build(); // GOOD: Build rejects this configuration

  public CorsPolicy WildcardAddedTwice() {
    var b = new CorsPolicyBuilder();
    b.WithOrigins("*");
    b.WithOrigins("*");
    b.AllowCredentials(); // GOOD: the list contains two wildcards
    return b.Build();
  }

  public CorsPolicy WildcardAfterTrusted() {
    var b = new CorsPolicyBuilder();
    b.WithOrigins("https://app.example.com");
    b.WithOrigins("*");
    b.AllowCredentials(); // GOOD: the list already contains an origin
    return b.Build();
  }

  public CorsPolicy WildcardAndTrusted() =>
    new CorsPolicyBuilder().WithOrigins("*", "https://app.example.com")
      .AllowCredentials().Build(); // GOOD: the list contains two entries

  public CorsPolicy WildcardAfterConstructorOrigin() =>
    new CorsPolicyBuilder("https://app.example.com").WithOrigins("*")
      .AllowCredentials().Build(); // GOOD: the constructor added an origin

  public CorsPolicy WildcardBeforeTrusted() =>
    new CorsPolicyBuilder().WithOrigins("*").WithOrigins("https://app.example.com")
      .AllowCredentials().Build(); // GOOD: a second entry is appended

  public CorsPolicy WildcardWithRestrictivePredicate() =>
    new CorsPolicyBuilder().WithOrigins("*")
      .SetIsOriginAllowed(origin => origin == "https://app.example.com")
      .AllowCredentials().Build(); // GOOD: Build rejects this configuration

  public CorsPolicy WildcardWithConditionalAppend(bool append) {
    var b = new CorsPolicyBuilder();
    b.WithOrigins("*");
    if (append) b.WithOrigins("https://app.example.com");
    b.AllowCredentials(); // GOOD: a singleton wildcard is rejected, and an appended literal is not a browser origin
    return b.Build();
  }

  private static void AddTrustedOrigin(CorsPolicyBuilder b) {
    b.WithOrigins("https://app.example.com");
  }

  public CorsPolicy WildcardAfterHelper() {
    var b = new CorsPolicyBuilder();
    AddTrustedOrigin(b);
    b.WithOrigins("*");
    b.AllowCredentials(); // GOOD: the helper appended an origin
    return b.Build();
  }

  public CorsPolicy WildcardBeforeHelper() {
    var b = new CorsPolicyBuilder();
    b.WithOrigins("*");
    AddTrustedOrigin(b);
    b.AllowCredentials(); // GOOD: the helper appended an origin
    return b.Build();
  }

  public CorsPolicy FluentWildcardBeforeHelper() {
    var b = new CorsPolicyBuilder().WithOrigins("*");
    AddTrustedOrigin(b);
    b.AllowCredentials(); // GOOD: the helper appended an origin
    return b.Build();
  }

  public CorsPolicy RejectingNullOriginPredicate() =>
    new CorsPolicyBuilder().SetIsOriginAllowed(origin => {
      if (origin == "null") throw new Exception();
      return origin == "null";
    }).AllowCredentials().Build(); // GOOD: the null origin throws

  public CorsPolicy ThrowingRestrictiveOverride() =>
    new CorsPolicyBuilder().SetIsOriginAllowed(_ => true)
      .SetIsOriginAllowed(origin => {
        if (origin != "https://app.example.com") throw new Exception();
        return origin == "https://app.example.com";
      }).AllowCredentials().Build(); // GOOD: the override is still restrictive

  public CorsPolicy ResetNullOriginList() {
    var b = new CorsPolicyBuilder();
    b.WithOrigins("null");
    b.AllowAnyOrigin();
    b.WithOrigins("https://app.example.com");
    b.AllowCredentials();
    return b.Build(); // GOOD: AllowAnyOrigin cleared the null entry
  }

  public CorsPolicy ConditionalNullPredicateOverride(bool restrict) {
    var b = new CorsPolicyBuilder();
    b.WithOrigins("null").AllowCredentials(); // BAD: the override is conditional
    if (restrict) b.SetIsOriginAllowed(o => o == "https://app.example.com");
    return b.Build();
  }

  public CorsPolicy NullBuildBeforePredicateOverride(bool early) {
    var b = new CorsPolicyBuilder();
    b.WithOrigins("null").AllowCredentials(); // BAD: the first build precedes the override
    if (early) return b.Build();
    b.SetIsOriginAllowed(o => o == "https://app.example.com");
    return b.Build();
  }

  public CorsPolicy ConditionalWildcard(bool flag) {
    var b = new CorsPolicyBuilder();
    b.SetIsOriginAllowed(_ => true).AllowCredentials(); // BAD: wildcard is conditional
    if (flag) b.AllowAnyOrigin();
    return b.Build();
  }

  public CorsPolicy BuildBeforeWildcard(bool early) {
    var b = new CorsPolicyBuilder();
    b.SetIsOriginAllowed(_ => true).AllowCredentials(); // BAD: early build succeeds
    if (early) return b.Build();
    b.AllowAnyOrigin();
    return b.Build();
  }

  public CorsPolicy AppendAfterRejectedBuild() {
    var b = new CorsPolicyBuilder();
    b.AllowAnyOrigin().SetIsOriginAllowed(_ => true).AllowCredentials();
    b.Build(); // GOOD: throws before the append
    b.WithOrigins("https://app.example.com");
    return b.Build();
  }

  public CorsPolicy ConstructorNull() =>
    new CorsPolicyBuilder("null").AllowCredentials().Build(); // BAD

  public CorsPolicy ConstructorNullWithAppend() =>
    new CorsPolicyBuilder("null").WithOrigins("https://app.example.com").AllowCredentials().Build(); // BAD

  public CorsPolicy ConstructorNullReset() =>
    new CorsPolicyBuilder("null").AllowAnyOrigin().WithOrigins("https://app.example.com")
      .AllowCredentials().Build(); // GOOD

  public CorsPolicy ConstructorNullRestricted() =>
    new CorsPolicyBuilder("null").SetIsOriginAllowed(o => o == "https://app.example.com")
      .AllowCredentials().Build(); // GOOD

  public CorsPolicy ConstructorWildcard() =>
    new CorsPolicyBuilder("*").SetIsOriginAllowed(_ => true).AllowCredentials().Build(); // GOOD: Build rejects it

  public CorsPolicy ConstructorWildcardWithAppend() =>
    new CorsPolicyBuilder("*").WithOrigins("https://app.example.com")
      .SetIsOriginAllowed(_ => true).AllowCredentials().Build(); // BAD

  public CorsPolicy ConstructorNullConditionalOverride(bool restrict) {
    var b = new CorsPolicyBuilder("null");
    b.AllowCredentials(); // BAD: restriction is conditional
    if (restrict) b.SetIsOriginAllowed(o => o == "https://app.example.com");
    return b.Build();
  }

  public CorsPolicy ConstructorNullBuildBeforeOverride(bool early) {
    var b = new CorsPolicyBuilder("null");
    b.AllowCredentials(); // BAD: early build retains null
    if (early) return b.Build();
    b.SetIsOriginAllowed(_ => false);
    return b.Build();
  }

  public CorsPolicy ConstructorNullDenied() =>
    new CorsPolicyBuilder("null").SetIsOriginAllowed(_ => false)
      .AllowCredentials().Build(); // GOOD

  public CorsPolicy ConstructorWildcardAppendAfterBuild() {
    var b = new CorsPolicyBuilder("*").SetIsOriginAllowed(_ => true).AllowCredentials();
    b.Build(); // GOOD: throws before the append
    b.WithOrigins("https://app.example.com");
    return b.Build();
  }
}