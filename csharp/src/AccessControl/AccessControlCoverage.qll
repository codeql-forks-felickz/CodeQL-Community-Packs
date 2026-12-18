/**
 * Provides shared definitions for C# access-control queries that extend the coverage of
 * `cs/web/insecure-direct-object-reference` and `cs/web/missing-function-level-access-control`.
 *
 * This library:
 * - models public WCF service operations (`[OperationContract]`) as web endpoints (`ActionMethod`),
 * - provides a broader notion of a state-changing action than `ActionMethod.isEdit()`,
 * - provides a heuristic for whether an action inspects the identity, roles or claims of the
 *   current caller (an ownership or role check), and
 * - recognizes the attributes and the application-wide configuration that require authorization.
 */

import csharp
import semmle.code.csharp.dataflow.DataFlow
import semmle.code.csharp.frameworks.microsoft.AspNetCore
import semmle.code.csharp.security.auth.ActionMethods
import semmle.code.csharp.frameworks.system.web.Http as SystemWebHttp
import semmle.code.csharp.frameworks.system.web.Mvc as SystemWebMvc

private predicate isServiceContract(ValueOrRefType t) {
  t.getAnAttribute()
      .getType()
      .hasFullyQualifiedName("System.ServiceModel", "ServiceContractAttribute")
}

private predicate isOperationContract(Method m) {
  m.getAnAttribute()
      .getType()
      .hasFullyQualifiedName("System.ServiceModel", "OperationContractAttribute") and
  isServiceContract(m.getDeclaringType())
}

/**
 * A WCF service operation, that is, a method marked with `[OperationContract]` on a
 * `[ServiceContract]` type, or a method implementing such an operation of a service contract
 * interface. These are remotely callable endpoints.
 */
class WcfServiceOperation extends ActionMethod {
  WcfServiceOperation() {
    this.fromSource() and
    exists(this.getBody()) and
    (
      isOperationContract(this)
      or
      isOperationContract(this.getAnUltimateImplementee())
    )
  }

  /** Gets the service contract declaration of this operation (itself, or the interface method it implements). */
  Method getAContractMethod() {
    result = this and isOperationContract(this)
    or
    result = this.getAnUltimateImplementee() and isOperationContract(result)
  }
}

/** Gets a lower-case version of `s`, with camelCase words separated by `_`. */
bindingset[s]
private string splitWords(string s) {
  result =
    s.regexpReplaceAll("([a-z0-9])([A-Z])", "$1_$2")
        .regexpReplaceAll("([A-Z])([A-Z][a-z])", "$1_$2")
        .toLowerCase()
}

/** Holds if `name` has a word that is specific to authentication or authorization. */
bindingset[name]
private predicate hasAuthenticationWord(string name) {
  splitWords(name)
      .regexpMatch("(.*_)?(auth|authenticat(e|ed|ion)|authoriz(e|ed|ation)|in_role)(_.*)?")
}

/**
 * Holds if `m` may perform a stateful action, such as editing, updating or deleting a resource.
 *
 * Unlike `ActionMethod.isEdit()`, this only looks at the words of the name of the action, not at
 * the name of its controller, and it adds further verbs (such as `update` and `remove`) and the
 * ASP.NET `[HttpPut]`, `[HttpPatch]` and `[HttpDelete]` attributes.
 */
predicate isStateChanging(ActionMethod m) {
  hasStateChangingWord(m.getName()) and
  not splitWords(m.getName()).regexpMatch("(.*_)?(on_change|changed)(_.*)?")
  or
  hasHttpAttribute(m, ["HttpPutAttribute", "HttpPatchAttribute", "HttpDeleteAttribute"])
}

bindingset[name]
private predicate hasStateChangingWord(string name) {
  splitWords(name)
      .regexpMatch("(.*_)?(update|delete|remove|edit|modify|change|set|save|cancel)(_.*)?")
}

/** Holds if the name of parameter `p` indicates that it identifies a resource, such as `id` or `orderId`. */
private predicate isIdParameter(Parameter p) {
  p.getName().regexpMatch("(?i)(id|idx)")
  or
  p.getName().regexpMatch(".*[a-z0-9](Id|ID|Idx)")
  or
  p.getName().regexpMatch("(?i).*_(id|idx)")
}

/** Holds if `m` has a parameter that identifies the resource being acted upon. */
predicate hasIdParameter(ActionMethod m) { isIdParameter(m.getAParameter()) }

/**
 * An expression that inspects the identity, roles or claims of the current caller, or that
 * performs an explicit authorization check.
 *
 * Only modeled identity types and members with an authentication-specific word in their name
 * qualify. Names of declaring types are not evidence of a current-user check.
 */
class CurrentUserCheck extends Expr {
  CurrentUserCheck() {
    this.(MethodCall)
        .getTarget()
        .hasFullyQualifiedName("System.Security.Principal", "IPrincipal", "IsInRole")
    or
    this.(PropertyAccess)
        .getTarget()
        .hasFullyQualifiedName("System.Security.Principal", "IIdentity", ["IsAuthenticated", "Name"])
    or
    this.getType()
        .(ValueOrRefType)
        .getABaseType*()
        .hasFullyQualifiedName("System.Security.Principal", ["IPrincipal", "IIdentity"])
    or
    this.getType()
        .(ValueOrRefType)
        .hasFullyQualifiedName("System.ServiceModel", ["ServiceSecurityContext", "OperationContext"])
    or
    hasAuthenticationWord(this.(Call).getTarget().getName())
    or
    hasAuthenticationWord(this.(MemberAccess).getTarget().getName())
  }
}

/** Gets the callable enclosing `e`, or a callable enclosing a lambda that encloses `e`. */
private Callable getAnEnclosingCallable(Expr e) {
  result = e.getEnclosingCallable()
  or
  result = getAnEnclosingCallable(e.getEnclosingCallable().(AnonymousFunctionExpr))
}

/**
 * Holds if `m`, or a source callable it (transitively) calls, inspects the current caller or
 * performs an explicit authorization check.
 */
predicate checksCurrentUser(ActionMethod m) {
  exists(Callable c, CurrentUserCheck check |
    m.getAnAuthorizingCallable().calls*(c) and
    c = getAnEnclosingCallable(check)
  )
}

private Class getAnUnboundBaseClass(ValueOrRefType t) {
  result = t.(Class).getBaseClass().getUnboundDeclaration()
}

/**
 * Gets an attribute that applies to `m`: directly, via an overridden method, or via its
 * declaring type or a base class.
 */
Attribute getAnApplicableAttribute(ActionMethod m) {
  result = m.getOverridee*().getAnAttribute() and
  (
    not m instanceof WcfServiceOperation
    or
    m.getOverridee*().getDeclaringType() instanceof Class and
    not m.getOverridee*().getDeclaringType() instanceof Interface
  )
  or
  result = getAnUnboundBaseClass*(m.getDeclaringType()).getAnAttribute()
}

private predicate isAuthorizeAttributeType(Class c) {
  c.hasFullyQualifiedName([
      "Microsoft.AspNetCore.Authorization", "System.Web.Mvc", "System.Web.Http"
    ], "AuthorizeAttribute")
}

private predicate isCoreAction(ActionMethod action) {
  action = any(MicrosoftAspNetCoreMvcController c).getAnActionMethod()
}

private predicate actionUsesFramework(ActionMethod action, string ns) {
  ns = ["Microsoft.AspNetCore.Authorization", "Microsoft.AspNetCore.Mvc"] and isCoreAction(action)
  or
  ns = "System.Web.Mvc" and action = any(SystemWebMvc::Controller c).getAnActionMethod()
  or
  ns = "System.Web.Http" and action = any(SystemWebHttp::ApiController c).getAnActionMethod()
}

/**
 * Holds if `a` is an attribute that may require authentication or authorization for `action`: an
 * `[Authorize]` attribute or a subclass of it, or a `[PrincipalPermission]` demand.
 * Implementing an authorization filter interface or inheriting a generic filter base is not
 * evidence that a filter authenticates callers.
 */
predicate isAuthorizationAttribute(ActionMethod action, Attribute a) {
  not isAllowAnonymousAttribute(action, a) and
  exists(Class base | base = a.getType().getABaseType*() |
    isAuthorizeAttributeType(base) and
    actionUsesFramework(action, base.getNamespace().getFullName()) and
    (not isCoreAction(action) or coreAttributeRequiresAuthentication(a))
    or
    not isCoreAction(action) and
    base.hasFullyQualifiedName("System.Security.Permissions", "PrincipalPermissionAttribute")
  )
}

private predicate coreAttributeRequiresAuthentication(Attribute attribute) {
  exists(string policy |
    policy =
      [attribute.getNamedArgument("Policy"), attribute.getConstructorArgument(0)]
          .(StringLiteral)
          .getValue() and
    namedPolicyRequiresAuthentication(policy)
  )
  or
  exists(string roles |
    roles = attribute.getNamedArgument("Roles").(StringLiteral).getValue() and
    roles.regexpMatch(".*[^ ,].*")
  )
  or
  not exists(attribute.getNamedArgument("Policy")) and
  not exists(attribute.getConstructorArgument(0)) and
  defaultPolicyRequiresAuthentication()
}

/** Holds if `a` supplies anonymous metadata recognized by the action's framework. */
predicate isAllowAnonymousAttribute(ActionMethod action, Attribute a) {
  isCoreAction(action) and
  a.getType()
      .getABaseType*()
      .hasFullyQualifiedName("Microsoft.AspNetCore.Authorization", "IAllowAnonymous")
  or
  exists(string ns |
    ns = ["System.Web.Mvc", "System.Web.Http"] and
    actionUsesFramework(action, ns) and
    a.getType().getABaseType*().hasFullyQualifiedName(ns, "AllowAnonymousAttribute")
  )
}

private predicate hasHttpAttribute(ActionMethod m, string attributeName) {
  exists(string ns |
    actionUsesFramework(m, ns) and
    m.getOverridee*().getAnAttribute().getType().hasFullyQualifiedName(ns, attributeName)
  )
}

private Expr getAnAcceptVerbsValue(Expr argument) {
  result = argument
  or
  result = argument.(ArrayCreation).getInitializer().getAnElement()
  or
  result = getAnAcceptVerbsValue(argument.(BitwiseOrExpr).getAnOperand())
}

private predicate hasAcceptedVerb(ActionMethod m, string verb) {
  exists(Attribute attribute, Expr value |
    attribute = m.getOverridee*().getAnAttribute() and
    exists(string ns |
      actionUsesFramework(m, ns) and
      attribute.getType().hasFullyQualifiedName(ns, "AcceptVerbsAttribute")
    ) and
    value = getAnAcceptVerbsValue(attribute.getConstructorArgument(_))
  |
    value.getType() instanceof StringType and verb = value.getValue().toLowerCase()
    or
    exists(EnumConstant flag | flag = value.(FieldAccess).getTarget() |
      flag.getDeclaringType().hasFullyQualifiedName("System.Web.Mvc", "HttpVerbs") and
      verb = flag.getName().toLowerCase()
    )
  )
}

/**
 * Holds if `m` is an action of a classic Web API controller that has no HTTP method attribute, so
 * that the framework selects the HTTP method from the prefix of the name of the action.
 */
bindingset[verbPrefix]
private predicate hasConventionBasedVerb(ActionMethod m, string verbPrefix) {
  m = any(SystemWebHttp::ApiController c).getAnActionMethod() and
  not hasHttpAttribute(m,
    [
      "HttpGetAttribute", "HttpPostAttribute", "HttpPutAttribute", "HttpDeleteAttribute",
      "HttpPatchAttribute", "HttpHeadAttribute", "HttpOptionsAttribute", "AcceptVerbsAttribute"
    ]) and
  m.getName().toLowerCase().matches(verbPrefix + "%")
}

/**
 * Holds if `m` is handled for a verb that is expected to change server state (`POST`, `PUT`,
 * `PATCH` or `DELETE`), because of an HTTP method attribute or, for classic Web API controllers,
 * the naming convention of the action.
 */
predicate hasMutatingHttpVerb(ActionMethod m) {
  hasHttpAttribute(m,
    ["HttpPostAttribute", "HttpPutAttribute", "HttpPatchAttribute", "HttpDeleteAttribute"])
  or
  hasAcceptedVerb(m, ["post", "put", "patch", "delete"])
  or
  hasConventionBasedVerb(m, ["post", "put", "patch", "delete"])
}

/** Holds if an HTTP method attribute allows `m` to handle GET. */
predicate hasHttpGet(ActionMethod m) {
  hasHttpAttribute(m, "HttpGetAttribute") or hasAcceptedVerb(m, "get")
}

private predicate isViewOrNotFoundResult(Expr e) {
  e.getType()
      .(ValueOrRefType)
      .hasName([
          "ViewResult", "PartialViewResult", "ViewResultBase", "NotFoundResult",
          "NotFoundObjectResult", "HttpNotFoundResult"
        ])
}

/**
 * Holds if `m` appears to display a view, such as the `GET` action that shows
 * an edit or delete form. Calls suggesting a write count even when they are
 * nested inside a local initializer or a return expression.
 */
predicate isReadOnlyViewAction(ActionMethod m) {
  not exists(ExprStmt s | s.getEnclosingCallable() = m) and
  not exists(Assignment write |
    write.getEnclosingCallable() = m and write.getLeftOperand() instanceof AssignableMemberAccess
  ) and
  not exists(MethodCall call, string name |
    call.getEnclosingCallable() = m and
    name = call.getTarget().getUndecoratedName() and
    (
      hasStateChangingWord(name) or
      splitWords(name).regexpMatch("(.*_)?(add|insert|create|upsert|persist|commit|write)(_.*)?")
    )
  ) and
  (
    isViewOrNotFoundResult(m.getExpressionBody())
    or
    forex(ReturnStmt r | r.getEnclosingCallable() = m | isViewOrNotFoundResult(r.getExpr()))
  )
}

/**
 * Holds if the name of `m` indicates that it is part of an authentication flow, such as
 * logging in, registering or resetting a password, which is expected to be reachable
 * anonymously.
 */
predicate isAuthenticationFlow(ActionMethod m) {
  splitWords(m.getName())
      .regexpMatch("(.*_)?(log_?in|log_?on|log_?out|log_?off|sign_?in|sign_?up|sign_?out|register|authenticate|forgot_password)(_.*)?")
  or
  splitWords(m.getName())
      .regexpMatch("(reset|confirm|verify)_(password|e_?mail|phone(_number)?|account)(_.*)?")
  or
  splitWords(m.getName())
      .regexpMatch("((get|create|issue|refresh|request)_)?((access|refresh|auth|bearer|jwt)_)?token|(.*_)?callback|challenge|error")
}

private predicate isFilterCollectionFor(Type t, ActionMethod action) {
  exists(ValueOrRefType base | base = t.(ValueOrRefType).getABaseType*() |
    base.hasFullyQualifiedName("Microsoft.AspNetCore.Mvc.Filters", "FilterCollection") and
    isCoreAction(action)
    or
    base.hasFullyQualifiedName("System.Web.Mvc", "GlobalFilterCollection") and
    actionUsesFramework(action, "System.Web.Mvc")
    or
    base.hasFullyQualifiedName("System.Web.Http.Filters", "HttpFilterCollection") and
    actionUsesFramework(action, "System.Web.Http")
  )
}

private predicate isRegisteredMvcOptions(Expr options, MethodCall add) {
  exists(MethodCall register, AnonymousFunctionExpr configure, Parameter parameter |
    register
        .getTarget()
        .hasFullyQualifiedName("Microsoft.Extensions.DependencyInjection",
          "MvcServiceCollectionExtensions", ["AddControllers", "AddControllersWithViews", "AddMvc"]) and
    configure = register.getAnArgument().stripImplicit() and
    parameter = configure.getParameter(0) and
    parameter.getType().hasFullyQualifiedName("Microsoft.AspNetCore.Mvc", "MvcOptions") and
    DataFlow::localFlow(DataFlow::parameterNode(parameter), DataFlow::exprNode(options)) and
    add.getControlFlowNode().postDominates(configure.getEntryPoint())
  )
}

private predicate isGlobalFilterReceiver(MethodCall add) {
  exists(PropertyRead filters, Property property |
    property = filters.getProperty() and
    property.hasName("Filters") and
    DataFlow::localExprFlow(filters, add.getQualifier()) and
    (
      property.getDeclaringType().hasFullyQualifiedName("System.Web.Mvc", "GlobalFilters")
      or
      property.getDeclaringType().hasFullyQualifiedName("System.Web.Http", "HttpConfiguration") and
      filters
          .getQualifier()
          .(PropertyRead)
          .getProperty()
          .hasFullyQualifiedName("System.Web.Http", "GlobalConfiguration", "Configuration")
      or
      property.getDeclaringType().hasFullyQualifiedName("Microsoft.AspNetCore.Mvc", "MvcOptions") and
      isRegisteredMvcOptions(filters.getQualifier(), add)
    )
  )
}

private predicate isKnownAuthorizationFilter(ValueOrRefType t) {
  t.getABaseType*()
      .hasFullyQualifiedName("Microsoft.AspNetCore.Mvc.Authorization", "AuthorizeFilter")
  or
  isAuthorizeAttributeType(t.getABaseType*())
}

private predicate filterRequiresAuthentication(ObjectCreation filter, ActionMethod action) {
  if isCoreAction(action)
  then
    filter
        .getObjectType()
        .hasFullyQualifiedName("Microsoft.AspNetCore.Mvc.Authorization", "AuthorizeFilter") and
    (
      filter.getTarget().getNumberOfParameters() = 0 and defaultPolicyRequiresAuthentication()
      or
      isEnforcingPolicy(filter.getArgument(0))
      or
      namedPolicyRequiresAuthentication(filter.getArgument(0).(StringLiteral).getValue())
    )
  else isKnownAuthorizationFilter(filter.getObjectType())
}

/** Holds if an authorization filter is added to a collection of global filters. */
private predicate hasGlobalAuthorizationFilter(ActionMethod action) {
  exists(MethodCall mc, ObjectCreation oc |
    mc.getTarget().hasName(["Add", "Insert"]) and
    isFilterCollectionFor(mc.getQualifier().getType(), action) and
    isGlobalFilterReceiver(mc) and
    filterRequiresAuthentication(oc, action) and
    DataFlow::localExprFlow(oc, mc.getAnArgument())
  )
  or
  exists(MethodCall mc, ConstructedMethod target |
    target = mc.getTarget() and
    target.getUndecoratedName() = "Add" and
    target
        .getDeclaringType()
        .hasFullyQualifiedName("Microsoft.AspNetCore.Mvc.Filters", "FilterCollection") and
    isFilterCollectionFor(target.getDeclaringType(), action) and
    isGlobalFilterReceiver(mc) and
    target
        .getTypeArgument(0)
        .hasFullyQualifiedName("Microsoft.AspNetCore.Mvc.Authorization", "AuthorizeFilter") and
    defaultPolicyRequiresAuthentication()
  )
}

private class EndpointAuthorizationConventionCall extends MethodCall {
  EndpointAuthorizationConventionCall() {
    this.getTarget()
        .getDeclaringType()
        .hasFullyQualifiedName("Microsoft.AspNetCore.Builder",
          "AuthorizationEndpointConventionBuilderExtensions") and
    this.getTarget().getUndecoratedName() = ["RequireAuthorization", "AllowAnonymous"]
  }

  Expr getBuilder() { result = [this.getQualifier(), this.getArgument(0)] }
}

private predicate flowsFromMapping(ControllerMappingCall mapping, Expr builder) {
  DataFlow::localExprFlow(mapping, builder)
  or
  exists(EndpointAuthorizationConventionCall convention |
    flowsFromMapping(mapping, convention.getBuilder()) and
    DataFlow::localExprFlow(convention, builder)
  )
}

private class ControllerMappingCall extends MethodCall {
  ControllerMappingCall() {
    this.getTarget()
        .hasFullyQualifiedName("Microsoft.AspNetCore.Builder",
          "ControllerEndpointRouteBuilderExtensions",
          [
            "MapControllers", "MapControllerRoute", "MapDefaultControllerRoute",
            "MapAreaControllerRoute"
          ])
  }

  /** Gets an authorization metadata call on the mapped endpoint builder. */
  private EndpointAuthorizationConventionCall getAuthorizationConvention(string name) {
    result.getTarget().getUndecoratedName() = name and
    flowsFromMapping(this, result.getBuilder())
  }

  /** Holds if anonymous endpoint metadata can apply to this mapping. */
  predicate mayAllowAnonymous() { exists(this.getAuthorizationConvention("AllowAnonymous")) }

  /** Holds if a policy requiring authentication is applied on every normal path from the mapping. */
  predicate requiresAuthorization() {
    exists(EndpointAuthorizationConventionCall ra |
      ra = this.getAuthorizationConvention("RequireAuthorization") and
      (
        ra.getTarget().getNumberOfParameters() = 1 and defaultPolicyRequiresAuthentication()
        or
        exists(Expr argument |
          argument = ra.getArgumentForParameter(ra.getTarget().getParameter(1)) and
          (
            isEnforcingPolicy(argument) or
            namedPolicyRequiresAuthentication([
                argument, argument.(ArrayCreation).getInitializer().getAnElement()
              ].(StringLiteral).getValue())
          )
        )
      ) and
      forex(ControlFlowNode mappingNode | mappingNode = this.getControlFlowNode() |
        ra.getControlFlowNode().strictlyPostDominates(mappingNode)
      )
    )
  }
}

/** Holds if a Core MVC endpoint can receive anonymous metadata from a controller mapping. */
predicate hasAnonymousControllerMapping(ActionMethod action) {
  isCoreAction(action) and exists(ControllerMappingCall m | m.mayAllowAnonymous())
}

private predicate isPolicyBuilderCall(MethodCall call, string methodName) {
  call.getTarget()
      .hasFullyQualifiedName("Microsoft.AspNetCore.Authorization", "AuthorizationPolicyBuilder",
        methodName)
}

private predicate reachesPolicyBuilder(Expr origin, Expr receiver) {
  DataFlow::localExprFlow(origin, receiver)
  or
  exists(MethodCall call |
    isPolicyBuilderCall(call,
      [
        "RequireAuthenticatedUser", "RequireRole", "RequireClaim", "RequireAssertion",
        "RequireUserName", "AddAuthenticationSchemes", "AddRequirements"
      ]) and
    reachesPolicyBuilder(origin, call.getQualifier()) and
    DataFlow::localExprFlow(call, receiver)
  )
}

private Expr getSingleLocalInitializer(Expr use) {
  exists(LocalVariable local |
    local = use.(LocalVariableRead).getTarget() and
    result = local.getVariableDeclExpr().getInitializer() and
    not exists(LocalVariableWrite write |
      write.getTarget() = local and write != local.getVariableDeclExpr().getAccess()
    )
  )
}

private predicate authorizationCallbackRequiresUser(AnonymousFunctionExpr configure) {
  exists(Parameter policy, MethodCall require |
    policy = configure.getParameter(0) and
    policy
        .getType()
        .hasFullyQualifiedName("Microsoft.AspNetCore.Authorization", "AuthorizationPolicyBuilder") and
    isPolicyBuilderCall(require, "RequireAuthenticatedUser") and
    DataFlow::localFlow(DataFlow::parameterNode(policy), DataFlow::exprNode(require.getQualifier())) and
    require.getControlFlowNode().postDominates(configure.getEntryPoint()) and
    not exists(PropertyRead requirements |
      requirements.getEnclosingCallable() = configure and
      requirements
          .getProperty()
          .hasFullyQualifiedName("Microsoft.AspNetCore.Authorization", "AuthorizationPolicyBuilder",
            "Requirements")
    )
  )
}

private predicate isExplicitEnforcingPolicy(Expr policy) {
  exists(MethodCall build, MethodCall require, ObjectCreation builder |
    build = policy and
    isPolicyBuilderCall(build, "Build") and
    isPolicyBuilderCall(require, "RequireAuthenticatedUser") and
    builder
        .getObjectType()
        .hasFullyQualifiedName("Microsoft.AspNetCore.Authorization", "AuthorizationPolicyBuilder") and
    reachesPolicyBuilder(builder, build.getQualifier()) and
    reachesPolicyBuilder(builder, require.getQualifier()) and
    forex(ControlFlowNode buildNode | buildNode = build.getControlFlowNode() |
      require.getControlFlowNode().strictlyDominates(buildNode)
    ) and
    not exists(PropertyRead requirements |
      requirements
          .getProperty()
          .hasFullyQualifiedName("Microsoft.AspNetCore.Authorization", "AuthorizationPolicyBuilder",
            "Requirements") and
      reachesPolicyBuilder(builder, requirements.getQualifier())
    )
  )
  or
  authorizationCallbackRequiresUser(policy.stripImplicit())
  or
  isExplicitEnforcingPolicy(getSingleLocalInitializer(policy))
}

private predicate isAuthorizationOptionsProperty(AssignableMemberAccess access, string name) {
  access
      .getTarget()
      .(Property)
      .hasFullyQualifiedName("Microsoft.AspNetCore.Authorization", "AuthorizationOptions", name)
}

private predicate isAuthorizationBuilderRegistration(MethodCall registration, string name) {
  registration
      .getTarget()
      .hasFullyQualifiedName("Microsoft.AspNetCore.Authorization", "AuthorizationBuilder", name)
}

bindingset[name]
private predicate getPolicyAssignment(string name, Expr site, Expr value) {
  exists(Assignment assignment |
    site = assignment and
    isAuthorizationOptionsProperty(assignment.getLeftOperand().(PropertyAccess), name) and
    value = assignment.getRightOperand()
  )
  or
  exists(MethodCall registration |
    site = registration and
    (
      isAuthorizationBuilderRegistration(registration, "Set" + name) and
      value = registration.getArgument(0)
      or
      isAuthorizationBuilderRegistration(registration, "Add" + name) and
      value = registration.getArgument(1)
    )
  )
}

private predicate isAlwaysFollowedBy(Expr before, Expr after) {
  forex(ControlFlowNode node | node = before.getControlFlowNode() |
    after.getControlFlowNode().strictlyPostDominates(node)
  )
}

private Expr getPolicyReceiver(Expr site) {
  result = site.(Assignment).getLeftOperand().(PropertyAccess).getQualifier()
  or
  result = site.(MethodCall).getQualifier()
}

private predicate sharePolicyReceiver(Expr first, Expr second) {
  exists(Parameter receiver |
    DataFlow::localFlow(DataFlow::parameterNode(receiver),
      DataFlow::exprNode(getPolicyReceiver(first))) and
    DataFlow::localFlow(DataFlow::parameterNode(receiver),
      DataFlow::exprNode(getPolicyReceiver(second)))
  )
  or
  exists(MethodCall register |
    isAuthorizationServiceCall(register, "AddAuthorizationBuilder") and
    authorizationBuilderFlowsFrom(register, getPolicyReceiver(first)) and
    authorizationBuilderFlowsFrom(register, getPolicyReceiver(second))
  )
}

bindingset[name]
private predicate getEffectivePolicyAssignment(string name, Expr site, Expr value) {
  getPolicyAssignment(name, site, value) and
  not exists(Expr later |
    getPolicyAssignment(name, later, _) and
    site.getEnclosingCallable() = later.getEnclosingCallable() and
    sharePolicyReceiver(site, later) and
    isAlwaysFollowedBy(site, later)
  )
}

private predicate defaultPolicyRequiresAuthentication() {
  forall(Expr value | getEffectivePolicyAssignment("DefaultPolicy", _, value) |
    isExplicitEnforcingPolicy(value)
  )
}

private predicate isEnforcingPolicy(Expr policy) {
  isExplicitEnforcingPolicy(policy)
  or
  isAuthorizationOptionsProperty(policy.(PropertyAccess), "DefaultPolicy") and
  forall(Expr value | getPolicyAssignment("DefaultPolicy", _, value) |
    isExplicitEnforcingPolicy(value)
  )
  or
  isEnforcingPolicy(getSingleLocalInitializer(policy))
}

private predicate getNamedPolicy(string name, Expr policy) {
  exists(MethodCall registration |
    (
      registration
          .getTarget()
          .hasFullyQualifiedName("Microsoft.AspNetCore.Authorization", "AuthorizationOptions",
            "AddPolicy")
      or
      isAuthorizationBuilderRegistration(registration,
        ["AddPolicy", "AddDefaultPolicy", "AddFallbackPolicy"])
    ) and
    name = registration.getArgument(0).(StringLiteral).getValue() and
    policy = registration.getArgument(1)
  )
}

private predicate namedPolicyRequiresAuthentication(string name) {
  forex(Expr policy | getNamedPolicy(name, policy) | isEnforcingPolicy(policy))
}

private predicate isAuthorizationServiceCall(MethodCall call, string name) {
  call.getTarget()
      .hasFullyQualifiedName("Microsoft.Extensions.DependencyInjection",
        "PolicyServiceCollectionExtensions", name)
}

private predicate authorizationBuilderFlowsFrom(MethodCall register, Expr receiver) {
  DataFlow::localExprFlow(register, receiver)
  or
  exists(MethodCall configure |
    isAuthorizationBuilderRegistration(configure,
      [
        "SetDefaultPolicy", "SetFallbackPolicy", "AddPolicy", "AddDefaultPolicy",
        "AddFallbackPolicy"
      ]) and
    authorizationBuilderFlowsFrom(register, configure.getQualifier()) and
    DataFlow::localExprFlow(configure, receiver)
  )
}

private predicate isRegisteredFallbackWrite(Expr site) {
  exists(Assignment write, MethodCall register, AnonymousFunctionExpr configure, Parameter options |
    site = write and
    isAuthorizationServiceCall(register, "AddAuthorization") and
    configure = register.getAnArgument().stripImplicit() and
    options = configure.getParameter(0) and
    DataFlow::localFlow(DataFlow::parameterNode(options),
      DataFlow::exprNode(write.getLeftOperand().(PropertyAccess).getQualifier()))
  )
  or
  exists(MethodCall set, MethodCall register |
    site = set and
    isAuthorizationServiceCall(register, "AddAuthorizationBuilder") and
    authorizationBuilderFlowsFrom(register, set.getQualifier())
  )
}

private predicate hasASPNetCoreAuthorizationMiddleware(ControllerMappingCall mapping) {
  exists(MethodCall build |
    build
        .getTarget()
        .hasFullyQualifiedName("Microsoft.AspNetCore.Builder", "WebApplicationBuilder", "Build") and
    DataFlow::localExprFlow(build, [mapping.getQualifier(), mapping.getArgument(0)])
  )
  or
  exists(
    MethodCall useAuthorization, MethodCall useEndpoints, AnonymousFunctionExpr configure,
    Parameter endpoints, Parameter app
  |
    useAuthorization
        .getTarget()
        .hasFullyQualifiedName("Microsoft.AspNetCore.Builder", "AuthorizationAppBuilderExtensions",
          "UseAuthorization") and
    useEndpoints
        .getTarget()
        .hasFullyQualifiedName("Microsoft.AspNetCore.Builder",
          "EndpointRoutingApplicationBuilderExtensions", "UseEndpoints") and
    configure = useEndpoints.getAnArgument().stripImplicit() and
    endpoints = configure.getParameter(0) and
    DataFlow::localFlow(DataFlow::parameterNode(endpoints),
      DataFlow::exprNode([mapping.getQualifier(), mapping.getArgument(0)])) and
    DataFlow::localFlow(DataFlow::parameterNode(app),
      DataFlow::exprNode([useAuthorization.getQualifier(), useAuthorization.getArgument(0)])) and
    DataFlow::localFlow(DataFlow::parameterNode(app),
      DataFlow::exprNode([useEndpoints.getQualifier(), useEndpoints.getArgument(0)])) and
    forex(ControlFlowNode endpointNode | endpointNode = useEndpoints.getControlFlowNode() |
      useAuthorization.getControlFlowNode().strictlyDominates(endpointNode)
    )
  )
}

private predicate hasEnforcingFallbackPolicy() {
  exists(Expr site |
    getEffectivePolicyAssignment("FallbackPolicy", site, _) and
    isRegisteredFallbackWrite(site) and
    site.getControlFlowNode().postDominates(site.getEnclosingCallable().getEntryPoint())
  ) and
  forall(Expr value | getEffectivePolicyAssignment("FallbackPolicy", _, value) |
    isEnforcingPolicy(value)
  ) and
  forex(ControllerMappingCall m | any() | hasASPNetCoreAuthorizationMiddleware(m))
}

/**
 * Holds if the application configures authorization globally, for example by registering an
 * `AuthorizeFilter` or a global `[Authorize]` filter, calling `RequireAuthorization()` on every
 * controller endpoint mapping, or setting an enforcing authorization `FallbackPolicy`.
 *
 * This assumes that a database holds a single application. A mapping only counts when no other
 * controller endpoint mapping of the database lacks `RequireAuthorization()`.
 */
predicate hasGlobalAuthorizationPolicy(ActionMethod action) {
  hasGlobalAuthorizationFilter(action)
  or
  isCoreAction(action) and
  (
    exists(ControllerMappingCall m | m.requiresAuthorization()) and
    not exists(ControllerMappingCall m | not m.requiresAuthorization())
    or
    hasEnforcingFallbackPolicy()
  )
}
