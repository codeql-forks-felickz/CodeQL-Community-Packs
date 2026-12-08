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

/** Holds if `creation` creates the builder configured by `call`. */
private predicate createdBuilder(ObjectCreation creation, CorsPolicyBuilderCall call) {
  creation
      .getType()
      .hasFullyQualifiedName("Microsoft.AspNetCore.Cors.Infrastructure", "CorsPolicyBuilder") and
  (
    getChainRoot(call) = creation
    or
    DataFlow::localExprFlow(creation, getChainRoot(call))
    or
    exists(LocalVariable v, LocalVariableDeclAndInitExpr initialization |
      getChainRoot(call) = v.getAnAccess() and
      initialization.getVariable() = v and
      (
        initialization.getInitializer() = creation or
        getChainRoot(initialization.getInitializer()) = creation
      ) and
      not exists(Assignment reassignment |
        reassignment.getTargetVariable() = v and
        not reassignment instanceof LocalVariableDeclAndInitExpr
      )
    )
  )
}

/** Holds if `c` makes the policy accept every origin. */
predicate allowsAnyOrigin(CorsPolicyBuilderCall c) { setIsOriginAllowedReturnsTrue(c) }

private predicate setsOnlyLiteralOrigin(CorsPolicyBuilderCall c, string value) {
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
    origin.getValue() = value and
    not exists(Expr otherReturn | allowed.canReturn(otherReturn) and otherReturn != comparison)
  )
}

/** Holds if `c` allows the literal null origin. */
private predicate allowsNullOrigin(CorsPolicyBuilderCall c) {
  setsOnlyLiteralOrigin(c, "null") and
  not exists(Callable allowed, ThrowElement thrown |
    allowed = getCallableFromExpr(c.getArgument(0)) and
    thrown.getEnclosingCallable() = allowed
  ) and
  not exists(CorsPolicyBuilderCall override |
    override != c and
    override.getTarget().hasName("SetIsOriginAllowed") and
    sameBuilder(c, override) and
    callComesAfter(c, override) and
    precedesPolicyConstruction(c, override)
  )
  or
  c.getTarget().hasName("WithOrigins") and
  exists(StringLiteral origin | origin.getValue() = "null" and c.getAnArgument() = origin) and
  not exists(CorsPolicyBuilderCall predicateCall |
    predicateCall.getTarget().hasName("SetIsOriginAllowed") and
    sameBuilder(c, predicateCall) and
    (
      predicateCall.getControlFlowNode().dominates(c.getControlFlowNode())
      or
      callComesAfter(c, predicateCall) and
      precedesPolicyConstruction(c, predicateCall)
    )
  ) and
  not exists(CorsPolicyBuilderCall reset |
    reset.getTarget().hasName("AllowAnyOrigin") and
    sameBuilder(c, reset) and
    callComesAfter(c, reset) and
    precedesPolicyConstruction(c, reset)
  )
}

/** Holds if `c` allows either every origin or the literal null origin. */
private predicate allowsUntrustedOrigin(CorsPolicyBuilderCall c, string originKind) {
  allowsAnyOrigin(c) and originKind = "any origin"
  or
  allowsNullOrigin(c) and originKind = "null origin"
}

/** Holds if building the policy rejects its singleton wildcard and credentials. */
private predicate rejectedWildcardPolicy(
  CorsPolicyBuilderCall credentials, CorsPolicyBuilderCall originSetting
) {
  exists(CorsPolicyBuilderCall wildcard |
    (
      wildcard.getTarget().hasName("AllowAnyOrigin") or
      singletonWildcardOrigins(wildcard)
    ) and
    sameBuilder(wildcard, credentials) and
    sameBuilder(wildcard, originSetting) and
    (
      wildcard.getControlFlowNode().dominates(credentials.getControlFlowNode())
      or
      callComesAfter(credentials, wildcard) and
      precedesPolicyConstruction(credentials, wildcard)
    ) and
    not exists(CorsPolicyBuilderCall append |
      append != wildcard and
      append.getTarget().hasName("WithOrigins") and
      append.getNumberOfArguments() > 0 and
      sameBuilder(wildcard, append) and
      callCanComeAfter(wildcard, append) and
      not exists(CorsPolicyBuilderCall build |
        build.getTarget().hasName("Build") and
        sameBuilder(wildcard, build) and
        wildcard.getControlFlowNode().dominates(build.getControlFlowNode()) and
        credentials.getControlFlowNode().dominates(build.getControlFlowNode()) and
        build.getControlFlowNode().dominates(append.getControlFlowNode()) and
        not exists(CorsPolicyBuilderCall earlierAppend |
          earlierAppend != wildcard and
          earlierAppend.getTarget().hasName("WithOrigins") and
          earlierAppend.getNumberOfArguments() > 0 and
          sameBuilder(wildcard, earlierAppend) and
          callCanComeAfter(wildcard, earlierAppend) and
          callCanComeAfter(earlierAppend, build)
        )
      )
    )
  )
  or
  exists(ObjectCreation creation |
    createdBuilder(creation, credentials) and
    createdBuilder(creation, originSetting) and
    creation.getNumberOfArguments() = 1 and
    creation.getArgument(0).(StringLiteral).getValue() = "*" and
    not exists(CorsPolicyBuilderCall append |
      append.getTarget().hasName("WithOrigins") and
      append.getNumberOfArguments() > 0 and
      createdBuilder(creation, append) and
      not exists(CorsPolicyBuilderCall build |
        build.getTarget().hasName("Build") and
        sameBuilder(credentials, build) and
        credentials.getControlFlowNode().dominates(build.getControlFlowNode()) and
        build.getControlFlowNode().dominates(append.getControlFlowNode()) and
        not exists(CorsPolicyBuilderCall earlierAppend |
          earlierAppend.getTarget().hasName("WithOrigins") and
          earlierAppend.getNumberOfArguments() > 0 and
          createdBuilder(creation, earlierAppend) and
          callCanComeAfter(earlierAppend, build)
        )
      )
    )
  )
}

/** Holds if `c` installs a known restrictive origin predicate. */
private predicate restrictsPredicate(CorsPolicyBuilderCall c) {
  exists(string value | setsOnlyLiteralOrigin(c, value) and value != "*")
}

/** Holds if `c` has a predicate that rejects the literal null origin. */
private predicate rejectsNullOrigin(CorsPolicyBuilderCall c) {
  exists(string value | setsOnlyLiteralOrigin(c, value) and value != "*" and value != "null")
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
    DataFlow::localFlow(DataFlow::parameterNode(parameter), DataFlow::exprNode(target))
    or
    exists(VariableAccess access |
      access.getTarget() = parameter and
      access instanceof VariableRead and
      not exists(VariableWrite reassignment |
        reassignment.getTarget() = parameter and
        reassignment.getControlFlowNode().dominates(access.getControlFlowNode())
      ) and
      DataFlow::localExprFlow(access, target)
    )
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

/** Holds if a registered callback applies both settings without suppressing overrides. */
private predicate activeCallbackPair(
  Callable callback, CorsPolicyBuilderCall credentials, CorsPolicyBuilderCall originSetting
) {
  exists(MethodCall credentialsAnchor, MethodCall originAnchor |
    credentialsAnchor = callbackSettingAnchor(callback, credentials) and
    originAnchor = callbackSettingAnchor(callback, originSetting) and
    (
      credentialsAnchor = originAnchor or
      credentialsAnchor.reachableFrom(originAnchor) or
      originAnchor.reachableFrom(credentialsAnchor)
    ) and
    not exists(CorsPolicyBuilderCall override |
      override.getEnclosingCallable() = callback and
      configuresCallbackBuilder(callback, override) and
      override.getTarget().hasName("DisallowCredentials") and
      override.getControlFlowNode().postDominates(credentialsAnchor.getControlFlowNode()) and
      callbackOverridePrecedesBuild(callback, credentialsAnchor, override)
    ) and
    not exists(CorsPolicyBuilderCall override |
      override.getEnclosingCallable() = callback and
      configuresCallbackBuilder(callback, override) and
      (
        setIsOriginAllowedReturnsTrue(originSetting) and restrictsPredicate(override)
        or
        allowsNullOrigin(originSetting) and rejectsNullOrigin(override)
      ) and
      override.getControlFlowNode().postDominates(originAnchor.getControlFlowNode()) and
      callbackOverridePrecedesBuild(callback, originAnchor, override)
    )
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
        setIsOriginAllowedReturnsTrue(anyOrigin) and restrictsPredicate(override)
        or
        allowsNullOrigin(anyOrigin) and rejectsNullOrigin(override)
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
  exists(Callable callback |
    registeredPolicyCallback(callback) and
    activeCallbackPair(callback, credentials, anyOrigin)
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
  CorsPolicyBuilderCall credentials, CorsPolicyBuilderCall anyOrigin, string originKind
) {
  credentials.getTarget().hasName("AllowCredentials") and
  allowsUntrustedOrigin(anyOrigin, originKind) and
  not rejectedWildcardPolicy(credentials, anyOrigin) and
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
        setIsOriginAllowedReturnsTrue(anyOrigin) and restrictsPredicate(override)
        or
        allowsNullOrigin(anyOrigin) and rejectsNullOrigin(override)
      ) and
      sameBuilder(anyOrigin, override) and
      callComesAfter(anyOrigin, override) and
      precedesPolicyConstruction(anyOrigin, override)
    )
  )
}

/** Holds if a built policy retains a literal null origin supplied to its constructor. */
predicate corsConstructorNullCredentials(CorsPolicyBuilderCall credentials, ObjectCreation creation) {
  credentials.getTarget().hasName("AllowCredentials") and
  createdBuilder(creation, credentials) and
  exists(StringLiteral origin | creation.getAnArgument() = origin and origin.getValue() = "null") and
  exists(CorsPolicyBuilderCall build |
    build.getTarget().hasName("Build") and
    sameBuilder(credentials, build) and
    callCanComeAfter(credentials, build)
  ) and
  not rejectedWildcardPolicy(credentials, credentials) and
  not exists(CorsPolicyBuilderCall override |
    sameBuilder(credentials, override) and
    override.getTarget().hasName(["AllowAnyOrigin", "DisallowCredentials", "SetIsOriginAllowed"]) and
    (
      override.getControlFlowNode().dominates(credentials.getControlFlowNode()) and
      not override.getTarget().hasName("DisallowCredentials")
      or
      callComesAfter(credentials, override) and
      precedesPolicyConstruction(credentials, override)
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
