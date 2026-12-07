import csharp
import DataFlow

/**
 * Gets the actual callable corresponding to the expression `e`.
 */
Callable getCallableFromExpr(Expr e) {
  exists(Expr dcArg | dcArg = e.(DelegateCreation).getArgument() |
    result = dcArg.(CallableAccess).getTarget() or
    result = dcArg.(AnonymousFunctionExpr)
  )
  or
  result = e
}

/** A call to a method of `Microsoft.AspNetCore.Cors.Infrastructure.CorsPolicyBuilder`. */
class CorsPolicyBuilderCall extends MethodCall {
  CorsPolicyBuilderCall() {
    this.getTarget()
        .getDeclaringType()
        .hasFullyQualifiedName("Microsoft.AspNetCore.Cors.Infrastructure", "CorsPolicyBuilder")
  }
}

/**
 * Gets the expression at the start of the fluent chain containing `c`.
 */
Expr getChainRoot(CorsPolicyBuilderCall c) {
  result = c.getQualifier() and not result instanceof CorsPolicyBuilderCall
  or
  result = getChainRoot(c.getQualifier())
}

/** Holds if `c1` and `c2` configure the same `CorsPolicyBuilder`. */
predicate sameBuilder(CorsPolicyBuilderCall c1, CorsPolicyBuilderCall c2) {
  exists(Expr r1, Expr r2 | r1 = getChainRoot(c1) and r2 = getChainRoot(c2) |
    r1 = r2
    or
    c1.getEnclosingCallable() = c2.getEnclosingCallable() and
    (
      DataFlow::localExprFlow(r1, r2)
      or
      DataFlow::localExprFlow(r2, r1)
    )
    or
    exists(LocalVariable v, LocalVariableDeclAndInitExpr initialization |
      c1.getEnclosingCallable() = c2.getEnclosingCallable() and
      (
        r1 = v.getAnAccess() and
        initialization.getVariable() = v and
        (
          r2 = initialization.getInitializer() or
          r2 = getChainRoot(initialization.getInitializer())
        )
        or
        r2 = v.getAnAccess() and
        initialization.getVariable() = v and
        (
          r1 = initialization.getInitializer() or
          r1 = getChainRoot(initialization.getInitializer())
        )
      ) and
      not exists(Assignment reassignment |
        reassignment.getTargetVariable() = v and
        not reassignment instanceof LocalVariableDeclAndInitExpr
      )
    )
  )
}

/** Holds if `later` is called after `earlier` in the same fluent chain or unconditionally later. */
private predicate callComesAfter(CorsPolicyBuilderCall earlier, CorsPolicyBuilderCall later) {
  earlier.getEnclosingCallable() = later.getEnclosingCallable() and
  (
    exists(CorsPolicyBuilderCall qualifier |
      qualifier = later.getQualifier() and
      (qualifier = earlier or callComesAfter(earlier, qualifier))
    )
    or
    later.getControlFlowNode().postDominates(earlier.getControlFlowNode())
  )
}

/** Holds if execution can proceed from `earlier` to `later`. */
private predicate callCanComeAfter(CorsPolicyBuilderCall earlier, CorsPolicyBuilderCall later) {
  earlier.getEnclosingCallable() = later.getEnclosingCallable() and
  later.reachableFrom(earlier)
}

/**
 * Holds if `override` runs before every explicit build that follows `configured`.
 * With a configuration callback, the framework builds the policy after the callback returns.
 */
private predicate precedesPolicyConstruction(
  CorsPolicyBuilderCall configured, CorsPolicyBuilderCall override
) {
  not exists(CorsPolicyBuilderCall build |
    build.getTarget().hasName("Build") and
    sameBuilder(configured, build) and
    callCanComeAfter(configured, build) and
    not override.getControlFlowNode().dominates(build.getControlFlowNode())
  )
}

/** Holds if `e` is provably true. */
private predicate isAlwaysTrue(Expr e) {
  e.(BoolLiteral).getBoolValue() = true
  or
  e.getValue() = "true"
  or
  e instanceof ConditionalExpr and
  isAlwaysTrue(e.(ConditionalExpr).getThen()) and
  isAlwaysTrue(e.(ConditionalExpr).getElse())
  or
  exists(Callable target | e = target.getACall() and alwaysReturnsTrue(target))
}

/** Holds if a callable returns only true and contains no explicit throw. */
private predicate alwaysReturnsTrue(Callable allowed) {
  allowed.getReturnType() instanceof BoolType and
  not exists(ThrowElement thrown | thrown.getEnclosingCallable() = allowed) and
  forex(Expr returnedExpr | allowed.canReturn(returnedExpr) | isAlwaysTrue(returnedExpr))
}

/**
 * Holds if SetIsOriginAllowed always returns true. This sets the Access-Control-Allow-Origin to the requester
 */
predicate setIsOriginAllowedReturnsTrue(MethodCall mc) {
  mc.getTarget()
      .hasFullyQualifiedName("Microsoft.AspNetCore.Cors.Infrastructure.CorsPolicyBuilder",
        "SetIsOriginAllowed") and
  exists(Callable allowed |
    allowed = getCallableFromExpr(mc.getArgument(0)) and
    alwaysReturnsTrue(allowed)
  )
}

/** Holds if `c` appends a known nonempty set of origins to the origin list. */
private predicate appendsOrigins(CorsPolicyBuilderCall c) {
  c.getTarget().hasName("WithOrigins") and
  c.getNumberOfArguments() > 0 and
  forall(Expr argument | argument = c.getAnArgument() | argument instanceof StringLiteral)
}

/** Holds if `c` appends the only origin to a freshly created empty builder. */
private predicate singletonWildcardOrigins(CorsPolicyBuilderCall c) {
  c.getTarget().hasName("WithOrigins") and
  c.getNumberOfArguments() = 1 and
  c.getArgument(0).(StringLiteral).getValue() = "*" and
  exists(ObjectCreation creation |
    creation
        .getType()
        .hasFullyQualifiedName("Microsoft.AspNetCore.Cors.Infrastructure", "CorsPolicyBuilder") and
    creation.getNumberOfArguments() = 0 and
    (
      getChainRoot(c) = creation
      or
      exists(LocalVariable v, LocalVariableDeclAndInitExpr initialization |
        getChainRoot(c) = v.getAnAccess() and
        initialization.getVariable() = v and
        initialization.getInitializer() = creation and
        not exists(Assignment reassignment |
          reassignment.getTargetVariable() = v and
          not reassignment instanceof LocalVariableDeclAndInitExpr
        )
      )
    )
  ) and
  not exists(CorsPolicyBuilderCall earlier |
    earlier != c and
    earlier.getTarget().hasName(["AllowAnyOrigin", "WithOrigins"]) and
    sameBuilder(earlier, c) and
    callCanComeAfter(earlier, c)
  ) and
  not exists(MethodCall otherCall, LocalVariable v |
    (
      getChainRoot(c) = v.getAnAccess()
      or
      exists(LocalVariableDeclAndInitExpr initialization |
        initialization.getVariable() = v and
        (
          initialization.getInitializer() = c
          or
          getChainRoot(initialization.getInitializer()) = getChainRoot(c)
        )
      )
    ) and
    otherCall.getAnArgument() = v.getAnAccess() and
    otherCall.getEnclosingCallable() = c.getEnclosingCallable() and
    (c.reachableFrom(otherCall) or otherCall.reachableFrom(c))
  )
}

/** Holds if `c` makes the policy accept every origin. */
predicate allowsAnyOrigin(CorsPolicyBuilderCall c) {
  c.getTarget().hasName("AllowAnyOrigin")
  or
  singletonWildcardOrigins(c)
  or
  setIsOriginAllowedReturnsTrue(c)
}

/** Holds if `c` installs a known restrictive origin predicate. */
private predicate restrictsPredicate(CorsPolicyBuilderCall c) {
  c.getTarget().hasName("SetIsOriginAllowed") and
  exists(
    Callable allowed, EqualityOperation comparison, VariableAccess parameter, StringLiteral origin
  |
    allowed = getCallableFromExpr(c.getArgument(0)) and
    allowed.canReturn(comparison) and
    comparison.getOperator() = "==" and
    parameter = comparison.getAnOperand() and
    origin = comparison.getAnOperand() and
    parameter.getTarget() = allowed.getParameter(0) and
    origin.getValue() != "*" and
    origin.getValue() != "null" and
    not exists(Expr otherReturn | allowed.canReturn(otherReturn) and otherReturn != comparison)
  )
}

/**
 * Holds if `target` receives the builder supplied as `parameter`, including through
 * arguments of helper methods.
 */
private predicate builderFromParameter(Parameter parameter, Expr target) {
  parameter
      .getType()
      .hasFullyQualifiedName("Microsoft.AspNetCore.Cors.Infrastructure", "CorsPolicyBuilder") and
  (
    DataFlow::localExprFlow(parameter.getAnAccess(), target)
    or
    exists(MethodCall call, Parameter next, int i |
      next = call.getTarget().getParameter(i) and
      builderFromParameter(parameter, call.getArgument(i)) and
      builderFromParameter(next, target)
    )
  )
}

/** Holds if the call configures the builder passed to the registration callback. */
private predicate configuresCallbackBuilder(Callable callback, CorsPolicyBuilderCall call) {
  builderFromParameter(callback.getParameter(0), getChainRoot(call))
}

/** A callback whose policy is registered and used. */
private predicate registeredPolicyCallback(Callable callback) {
  exists(MethodCall addPolicy |
    addPolicy
        .getTarget()
        .hasFullyQualifiedName("Microsoft.AspNetCore.Cors.Infrastructure.CorsOptions", "AddPolicy") and
    usedPolicy(addPolicy) and
    callback = getCallableFromExpr(addPolicy.getArgument(1))
    or
    addPolicy
        .getTarget()
        .hasFullyQualifiedName("Microsoft.AspNetCore.Cors.Infrastructure.CorsOptions",
          "AddDefaultPolicy") and
    callback = getCallableFromExpr(addPolicy.getArgument(0))
  )
}

/**
 * Gets the call in the callback at which a setting is applied to its builder, either
 * directly or by passing the builder to a helper.
 */
private MethodCall callbackSettingAnchor(Callable callback, CorsPolicyBuilderCall setting) {
  setting.getEnclosingCallable() = callback and
  configuresCallbackBuilder(callback, setting) and
  result = setting
  or
  exists(Parameter parameter, int i |
    result.getEnclosingCallable() = callback and
    parameter = result.getTarget().getParameter(i) and
    builderFromParameter(callback.getParameter(0), result.getArgument(i)) and
    builderFromParameter(parameter, getChainRoot(setting))
  )
}

/** Holds if no reachable explicit build can precede this callback override. */
private predicate callbackOverridePrecedesBuild(
  Callable callback, MethodCall configuredAnchor, CorsPolicyBuilderCall override
) {
  not exists(CorsPolicyBuilderCall build |
    build.getTarget().hasName("Build") and
    build.getEnclosingCallable() = callback and
    configuresCallbackBuilder(callback, build) and
    build.reachableFrom(configuredAnchor) and
    not override.getControlFlowNode().dominates(build.getControlFlowNode())
  )
}

/** Holds if a callback combines settings configured at distinct call sites. */
private predicate splitCallbackSettings(
  CorsPolicyBuilderCall credentials, CorsPolicyBuilderCall anyOrigin
) {
  exists(Callable callback, MethodCall credentialsAnchor, MethodCall originAnchor |
    registeredPolicyCallback(callback) and
    credentialsAnchor = callbackSettingAnchor(callback, credentials) and
    originAnchor = callbackSettingAnchor(callback, anyOrigin) and
    credentialsAnchor != originAnchor and
    (
      credentialsAnchor.reachableFrom(originAnchor)
      or
      originAnchor.reachableFrom(credentialsAnchor)
    ) and
    not exists(CorsPolicyBuilderCall override |
      override.getTarget().hasName("DisallowCredentials") and
      (
        sameBuilder(credentials, override) and
        callComesAfter(credentials, override) and
        precedesPolicyConstruction(credentials, override)
        or
        override.getEnclosingCallable() = callback and
        configuresCallbackBuilder(callback, override) and
        override.getControlFlowNode().postDominates(credentialsAnchor.getControlFlowNode()) and
        callbackOverridePrecedesBuild(callback, credentialsAnchor, override)
      )
    ) and
    not exists(CorsPolicyBuilderCall override |
      override != anyOrigin and
      (
        anyOrigin.getTarget().hasName(["AllowAnyOrigin", "WithOrigins"]) and
        appendsOrigins(override)
        or
        setIsOriginAllowedReturnsTrue(anyOrigin) and restrictsPredicate(override)
      ) and
      (
        sameBuilder(anyOrigin, override) and
        callComesAfter(anyOrigin, override) and
        precedesPolicyConstruction(anyOrigin, override)
        or
        override.getEnclosingCallable() = callback and
        configuresCallbackBuilder(callback, override) and
        override.getControlFlowNode().postDominates(originAnchor.getControlFlowNode()) and
        callbackOverridePrecedesBuild(callback, originAnchor, override)
      )
    )
  )
}

/**
 * Holds if the credentials and origin settings are part of an active named policy,
 * the default policy, or a built policy.
 */
private predicate activePolicy(CorsPolicyBuilderCall credentials, CorsPolicyBuilderCall anyOrigin) {
  exists(MethodCall addPolicy |
    (
      addPolicy
          .getTarget()
          .hasFullyQualifiedName("Microsoft.AspNetCore.Cors.Infrastructure.CorsOptions", "AddPolicy") and
      usedPolicy(addPolicy) and
      configuresCallbackBuilder(getCallableFromExpr(addPolicy.getArgument(1)), credentials) and
      configuresCallbackBuilder(getCallableFromExpr(addPolicy.getArgument(1)), anyOrigin)
      or
      addPolicy
          .getTarget()
          .hasFullyQualifiedName("Microsoft.AspNetCore.Cors.Infrastructure.CorsOptions",
            "AddDefaultPolicy") and
      configuresCallbackBuilder(getCallableFromExpr(addPolicy.getArgument(0)), credentials) and
      configuresCallbackBuilder(getCallableFromExpr(addPolicy.getArgument(0)), anyOrigin)
    )
  )
  or
  exists(CorsPolicyBuilderCall build |
    build.getTarget().hasName("Build") and
    sameBuilder(credentials, build) and
    sameBuilder(anyOrigin, build) and
    callCanComeAfter(credentials, build) and
    callCanComeAfter(anyOrigin, build)
  )
}

/** Holds if `credentials` enables credentials for an any-origin policy. */
predicate corsMisconfigurationCredentials(
  CorsPolicyBuilderCall credentials, CorsPolicyBuilderCall anyOrigin
) {
  credentials.getTarget().hasName("AllowCredentials") and
  allowsAnyOrigin(anyOrigin) and
  (
    credentials.getEnclosingCallable() != anyOrigin.getEnclosingCallable() and
    splitCallbackSettings(credentials, anyOrigin)
    or
    sameBuilder(credentials, anyOrigin) and
    (
      callCanComeAfter(credentials, anyOrigin)
      or
      callCanComeAfter(anyOrigin, credentials)
    ) and
    activePolicy(credentials, anyOrigin) and
    not exists(CorsPolicyBuilderCall override |
      override.getTarget().hasName("DisallowCredentials") and
      sameBuilder(credentials, override) and
      callComesAfter(credentials, override) and
      precedesPolicyConstruction(credentials, override)
    ) and
    not exists(CorsPolicyBuilderCall override |
      override != anyOrigin and
      (
        anyOrigin.getTarget().hasName(["AllowAnyOrigin", "WithOrigins"]) and
        appendsOrigins(override)
        or
        setIsOriginAllowedReturnsTrue(anyOrigin) and restrictsPredicate(override)
      ) and
      sameBuilder(anyOrigin, override) and
      callComesAfter(anyOrigin, override) and
      precedesPolicyConstruction(anyOrigin, override)
    )
  )
}

/**
 * Holds if UseCors is called with the relevant cors policy
 */
predicate usedPolicy(MethodCall add_policy) {
  exists(MethodCall uc |
    uc.getTarget()
        .hasFullyQualifiedName("Microsoft.AspNetCore.Builder.CorsMiddlewareExtensions", "UseCors") and
    (
      // Same hardcoded name
      uc.getArgument(1).getValue() = add_policy.getArgument(0).getValue() or
      // Same variable access
      uc.getArgument(1).(VariableAccess).getTarget() =
        add_policy.getArgument(0).(VariableAccess).getTarget() or
      DataFlow::localExprFlow(add_policy.getArgument(0), uc.getArgument(1))
    )
  ) and
  add_policy
      .getTarget()
      .hasFullyQualifiedName("Microsoft.AspNetCore.Cors.Infrastructure.CorsOptions", "AddPolicy")
}
