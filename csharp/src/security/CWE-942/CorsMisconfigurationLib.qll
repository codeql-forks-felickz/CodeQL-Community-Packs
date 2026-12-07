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
        (r2 = initialization.getInitializer() or r2.getParent*() = initialization.getInitializer())
        or
        r2 = v.getAnAccess() and
        initialization.getVariable() = v and
        (r1 = initialization.getInitializer() or r1.getParent*() = initialization.getInitializer())
      ) and
      not exists(Assignment reassignment |
        reassignment.getTargetVariable() = v and
        not reassignment instanceof LocalVariableDeclAndInitExpr
      )
    )
  )
}

/** Holds if `c` is inside an if branch. */
private predicate isConditionalOverride(CorsPolicyBuilderCall c) {
  exists(IfStmt branch |
    c.getEnclosingStmt().getParent*() = branch.getThen()
    or
    c.getEnclosingStmt().getParent*() = branch.getElse()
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
    callComesAfter(configured, build) and
    not callComesAfter(override, build)
  )
}

/** Holds if `e` is the literal boolean value `true`. */
private predicate isLiteralTrue(Expr e) {
  e.(BoolLiteral).getBoolValue() = true
  or
  e instanceof ConditionalExpr and
  isLiteralTrue(e.(ConditionalExpr).getThen()) and
  isLiteralTrue(e.(ConditionalExpr).getElse())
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
    allowed.getReturnType() instanceof BoolType and
    exists(Expr returnedExpr | allowed.canReturn(returnedExpr)) and
    forex(Expr returnedExpr | allowed.canReturn(returnedExpr) | isLiteralTrue(returnedExpr))
  )
}

/** Holds if `c` makes the policy accept every origin. */
predicate allowsAnyOrigin(CorsPolicyBuilderCall c) {
  c.getTarget().hasName("AllowAnyOrigin")
  or
  setIsOriginAllowedReturnsTrue(c)
}

/** Holds if `c` replaces an any-origin setting with a statically known restrictive setting. */
private predicate restrictsOrigins(CorsPolicyBuilderCall c) {
  c.getTarget().hasName("WithOrigins") and
  c.getNumberOfArguments() > 0 and
  forall(Expr argument | argument = c.getAnArgument() |
    exists(StringLiteral origin |
      origin = argument and
      origin.getValue() != "*" and
      origin.getValue() != "null"
    )
  )
  or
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
      getCallableFromExpr(addPolicy.getArgument(1)) = credentials.getEnclosingCallable() and
      getCallableFromExpr(addPolicy.getArgument(1)) = anyOrigin.getEnclosingCallable()
      or
      addPolicy
          .getTarget()
          .hasFullyQualifiedName("Microsoft.AspNetCore.Cors.Infrastructure.CorsOptions",
            "AddDefaultPolicy") and
      getCallableFromExpr(addPolicy.getArgument(0)) = credentials.getEnclosingCallable() and
      getCallableFromExpr(addPolicy.getArgument(0)) = anyOrigin.getEnclosingCallable()
    )
  )
  or
  exists(CorsPolicyBuilderCall build |
    build.getTarget().hasName("Build") and
    sameBuilder(credentials, build) and
    sameBuilder(anyOrigin, build) and
    callComesAfter(credentials, build) and
    callComesAfter(anyOrigin, build)
  )
}

/** Holds if `credentials` enables credentials for an any-origin policy. */
predicate corsMisconfigurationCredentials(
  CorsPolicyBuilderCall credentials, CorsPolicyBuilderCall anyOrigin
) {
  credentials.getTarget().hasName("AllowCredentials") and
  allowsAnyOrigin(anyOrigin) and
  sameBuilder(credentials, anyOrigin) and
  activePolicy(credentials, anyOrigin) and
  not exists(CorsPolicyBuilderCall override |
    override.getTarget().hasName("DisallowCredentials") and
    sameBuilder(credentials, override) and
    not isConditionalOverride(override) and
    callComesAfter(credentials, override) and
    precedesPolicyConstruction(credentials, override)
  ) and
  not exists(CorsPolicyBuilderCall override |
    restrictsOrigins(override) and
    sameBuilder(anyOrigin, override) and
    not isConditionalOverride(override) and
    callComesAfter(anyOrigin, override) and
    precedesPolicyConstruction(anyOrigin, override)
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
