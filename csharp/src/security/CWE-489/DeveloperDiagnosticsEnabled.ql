/**
 * @name Developer diagnostics exposed to remote users
 * @description Enabling ASP.NET Core developer error pages without a suitable environment
 *              restriction or enabling ASP.NET page tracing for remote requests exposes
 *              sensitive diagnostics.
 * @kind problem
 * @problem.severity warning
 * @security-severity 5.4
 * @precision high
 * @id githubsecuritylab/cs/developer-diagnostics-enabled
 * @tags security
 *       experimental
 *       external/cwe/cwe-209
 *       external/cwe/cwe-489
 */

import csharp
import semmle.code.csharp.controlflow.Guards

/** Holds if `name` is a constant hosting environment name other than production or staging. */
bindingset[name]
predicate isNonProductionEnvironmentName(string name) {
  not name.toLowerCase() = ["production", "staging"]
}

/** Holds if `receiver` has a hosting-environment type. */
predicate isHostingEnvironmentReceiver(Expr receiver) {
  exists(RefType t |
    t = receiver.getType() and
    (
      t.getABaseType*()
          .hasFullyQualifiedName("Microsoft.AspNetCore.Hosting",
            ["IHostingEnvironment", "IWebHostEnvironment"])
      or
      t.getABaseType*().hasFullyQualifiedName("Microsoft.Extensions.Hosting", "IHostEnvironment")
    )
  )
}

/**
 * Holds if `g` evaluating to `v` implies that the application runs in a non-production
 * hosting environment.
 */
predicate isNonProductionEnvironmentGuard(Guard g, boolean v) {
  exists(MethodCall mc | mc = g |
    (
      isHostingEnvironmentReceiver(mc.getQualifier())
      or
      isHostingEnvironmentReceiver(mc.getArgument(0))
    ) and
    mc.getTarget().hasName("IsDevelopment") and
    v = true
    or
    (
      isHostingEnvironmentReceiver(mc.getQualifier())
      or
      isHostingEnvironmentReceiver(mc.getArgument(0))
    ) and
    mc.getTarget().hasName("IsProduction") and
    v = false
    or
    (
      isHostingEnvironmentReceiver(mc.getQualifier())
      or
      isHostingEnvironmentReceiver(mc.getArgument(0))
    ) and
    mc.getTarget().hasName("IsEnvironment") and
    exists(string name | name = mc.getArgument(mc.getNumberOfArguments() - 1).getValue() |
      isNonProductionEnvironmentName(name) and v = true
      or
      name.toLowerCase() = "production" and v = false
    )
  )
  or
  exists(EqualityOperation eq, PropertyAccess pa, string name |
    eq = g and
    pa = eq.getAnOperand() and
    pa.getTarget().hasName("EnvironmentName") and
    isHostingEnvironmentReceiver(pa.getQualifier()) and
    name = eq.getAnOperand().getValue()
  |
    eq instanceof EQExpr and
    (
      isNonProductionEnvironmentName(name) and v = true
      or
      name.toLowerCase() = "production" and v = false
    )
    or
    eq instanceof NEExpr and
    (
      isNonProductionEnvironmentName(name) and v = false
      or
      name.toLowerCase() = "production" and v = true
    )
  )
}

/** Holds if `e` is directly guarded by a non-production hosting-environment check. */
predicate isEnvironmentGuarded(Expr e) {
  exists(Guard g, GuardValue v |
    isNonProductionEnvironmentGuard(g, v.asBooleanValue()) and
    g.controlsNode(e.getControlFlowNode(), v)
  )
}

/** Holds if `m` has an unguarded direct call or is used as a delegate. */
predicate hasUnguardedExplicitUse(Method m) {
  exists(MethodCall caller |
    caller.getTarget() = m and
    not isEnvironmentGuarded(caller)
  )
  or
  exists(MethodAccess access | access.getTarget() = m)
}

/** Holds if `startupType` is explicitly registered without an environment check. */
predicate hasUnguardedStartupRegistration(Type startupType) {
  exists(MethodCall call |
    call.getTarget().getUndecoratedName() = "UseStartup" and
    call.getTarget().getDeclaringType().getNamespace().getFullName() =
      "Microsoft.AspNetCore.Hosting" and
    (
      call.getTarget().(ConstructedMethod).getTypeArgument(0) = startupType
      or
      call.getAnArgument().(TypeofExpr).getTypeAccess().getType() = startupType
    ) and
    not isEnvironmentGuarded(call)
  )
}

/** Holds if `e` is only evaluated in a non-production hosting environment. */
predicate isNonProductionOnly(Expr e) {
  isEnvironmentGuarded(e)
  or
  exists(Method m |
    m = e.getEnclosingCallable() and
    not hasUnguardedExplicitUse(m) and
    (
      m.getName().toLowerCase() = "configuredevelopment"
      or
      m.getDeclaringType().getName().toLowerCase() = "startupdevelopment" and
      not hasUnguardedStartupRegistration(m.getDeclaringType())
    )
  )
  or
  exists(Method m |
    m = e.getEnclosingCallable() and
    m.isPrivate() and
    not hasUnguardedExplicitUse(m) and
    exists(MethodCall caller | caller.getTarget() = m)
  )
}

/** Holds if `e` is a check that the request comes from the local machine. */
predicate isLocalRequestCheck(Expr e) {
  exists(Property p |
    p = e.(PropertyAccess).getTarget() and
    p.hasName("IsLocal") and
    p.getDeclaringType()
        .getABaseType*()
        .hasFullyQualifiedName("System.Web", ["HttpRequest", "HttpRequestBase"])
  )
}

/** Holds if `e` is only evaluated for requests from the local machine. */
predicate isLocalRequestOnly(Expr e) {
  exists(Guard g, GuardValue v |
    isLocalRequestCheck(g) and
    v.asBooleanValue() = true and
    g.controlsNode(e.getControlFlowNode(), v)
  )
}

from Expr e, string msg
where
  exists(MethodCall mc | mc = e |
    mc.getTarget().hasName(["UseDeveloperExceptionPage", "UseDatabaseErrorPage"]) and
    mc.getTarget().getDeclaringType().getNamespace().getFullName() = "Microsoft.AspNetCore.Builder" and
    not isNonProductionOnly(mc) and
    msg =
      "'" + mc.getTarget().getName() +
        "' may expose detailed exception information to remote users."
  )
  or
  exists(AssignExpr a, Property p | a = e |
    a.getLeftOperand().(PropertyAccess).getTarget() = p and
    p.hasName("IsEnabled") and
    p.getDeclaringType().hasFullyQualifiedName("System.Web", "TraceContext") and
    not a.getRightOperand().getValue() = "false" and
    not isLocalRequestCheck(a.getRightOperand()) and
    not isLocalRequestOnly(a) and
    msg =
      "ASP.NET page tracing is enabled at runtime, exposing request headers, cookies, session state and server variables to remote users."
  )
select e, msg
