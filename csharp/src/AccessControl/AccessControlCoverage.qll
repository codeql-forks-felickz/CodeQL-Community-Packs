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
import semmle.code.csharp.security.auth.ActionMethods
import semmle.code.csharp.frameworks.system.web.Http as SystemWebHttp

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
  splitWords(m.getName())
      .regexpMatch("(.*_)?(update|delete|remove|edit|modify|change|set|save|cancel)(_.*)?") and
  not splitWords(m.getName()).regexpMatch("(.*_)?(on_change|changed)(_.*)?")
  or
  hasHttpAttribute(m, ["HttpPutAttribute", "HttpPatchAttribute", "HttpDeleteAttribute"])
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
 * qualify: a name that merely contains the letters `auth`, such as `Author`, does not.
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
    hasAuthenticationWord(this.(Call).getTarget().getDeclaringType().getName())
    or
    hasAuthenticationWord(this.(MemberAccess).getTarget().getName())
    or
    hasAuthenticationWord(this.(MemberAccess).getTarget().getDeclaringType().getName())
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

private predicate isAllowAnonymousAttributeType(Class c) {
  c.hasFullyQualifiedName([
      "Microsoft.AspNetCore.Authorization", "System.Web.Mvc", "System.Web.Http"
    ], "AllowAnonymousAttribute")
}

/** Holds if `c` is a framework class that custom authorization attributes derive from. */
private predicate isAuthorizationAttributeBase(Class c) {
  isAuthorizeAttributeType(c)
  or
  c.hasFullyQualifiedName("System.Web.Http.Filters", "AuthorizationFilterAttribute")
  or
  c.hasFullyQualifiedName("System.Security.Permissions", "PrincipalPermissionAttribute")
}

/** Holds if `t` is a framework filter interface that is used to implement authorization filters. */
private predicate isAuthorizationFilterInterface(Interface t) {
  t.hasFullyQualifiedName(["Microsoft.AspNetCore.Mvc.Filters", "System.Web.Mvc"],
    ["IAuthorizationFilter", "IAsyncAuthorizationFilter"])
  or
  t.hasFullyQualifiedName("Microsoft.AspNetCore.Authorization", "IAuthorizeData")
}

/**
 * Holds if `c` is a framework filter that implements an authorization filter interface without
 * authenticating the caller, such as `[RequireHttps]` or `[ValidateAntiForgeryToken]`.
 */
private predicate isNonAuthenticatingFilter(Class c) {
  c.hasFullyQualifiedName(["Microsoft.AspNetCore.Mvc", "System.Web.Mvc"],
    [
      "RequireHttpsAttribute", "ValidateAntiForgeryTokenAttribute",
      "AutoValidateAntiforgeryTokenAttribute"
    ])
}

/** Holds if `c` is declared by the framework, as opposed to the analyzed application. */
private predicate isFrameworkType(Class c) {
  c.getNamespace().getFullName().regexpMatch("(System|Microsoft)(\\..*)?")
}

/**
 * Holds if `c` is an attribute declared by the application that implements an authorization
 * filter interface, and does not derive from a filter that is known not to authenticate callers.
 */
private predicate isCustomAuthorizationFilter(Class c) {
  not isFrameworkType(c) and
  isAuthorizationFilterInterface(c.getABaseType*()) and
  not isNonAuthenticatingFilter(c.getABaseType*())
}

/**
 * Holds if `a` is an attribute that may require authentication or authorization: an
 * `[Authorize]` attribute or a subclass of it, a Web API authorization filter, a
 * `[PrincipalPermission]` demand, or a custom authorization filter of the application.
 * Informational attributes and non-authenticating filters such as `[RequireHttps]` do not count.
 */
predicate isAuthorizationAttribute(Attribute a) {
  not isAllowAnonymousAttributeType(a.getType()) and
  (
    isAuthorizationAttributeBase(a.getType().getABaseType*())
    or
    isCustomAuthorizationFilter(a.getType())
  )
}

/** Holds if `a` is an `[AllowAnonymous]` attribute. */
predicate isAllowAnonymousAttribute(Attribute a) { isAllowAnonymousAttributeType(a.getType()) }

private predicate hasHttpAttribute(ActionMethod m, string attributeName) {
  m.getOverridee*()
      .getAnAttribute()
      .getType()
      .hasFullyQualifiedName(["Microsoft.AspNetCore.Mvc", "System.Web.Mvc", "System.Web.Http"],
        attributeName)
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
  hasConventionBasedVerb(m, ["post", "put", "patch", "delete"])
}

/** Holds if `m` has an `[HttpGet]` attribute. */
predicate hasHttpGet(ActionMethod m) { hasHttpAttribute(m, "HttpGetAttribute") }

private predicate isViewOrNotFoundResult(Expr e) {
  e.getType()
      .(ValueOrRefType)
      .hasName([
          "ViewResult", "PartialViewResult", "ViewResultBase", "NotFoundResult",
          "NotFoundObjectResult", "HttpNotFoundResult"
        ])
}

/**
 * Holds if `m` has a block body that only displays a view, such as the `GET` action that shows
 * an edit or delete form: it returns only views or not-found results and has no expression
 * statement (such as a call that saves or removes data).
 */
predicate isReadOnlyViewAction(ActionMethod m) {
  exists(m.getStatementBody()) and
  not exists(ExprStmt s | s.getEnclosingCallable() = m) and
  exists(ReturnStmt r | r.getEnclosingCallable() = m) and
  forall(ReturnStmt r | r.getEnclosingCallable() = m | isViewOrNotFoundResult(r.getExpr()))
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

private predicate isFilterCollection(Type t) {
  t.(ValueOrRefType)
      .getABaseType*()
      .hasFullyQualifiedName([
          "Microsoft.AspNetCore.Mvc.Filters", "System.Web.Mvc", "System.Web.Http.Filters"
        ], ["FilterCollection", "GlobalFilterCollection", "HttpFilterCollection"])
}

private predicate isKnownAuthorizationFilter(ValueOrRefType t) {
  t.getABaseType*()
      .hasFullyQualifiedName("Microsoft.AspNetCore.Mvc.Authorization", "AuthorizeFilter")
  or
  isAuthorizeAttributeType(t.getABaseType*())
}

/** Holds if an authorization filter is added to a collection of global filters. */
private predicate hasGlobalAuthorizationFilter() {
  exists(MethodCall mc, ObjectCreation oc |
    mc.getTarget().hasName(["Add", "Insert"]) and
    isFilterCollection(mc.getQualifier().getType()) and
    isKnownAuthorizationFilter(oc.getObjectType()) and
    DataFlow::localExprFlow(oc, mc.getAnArgument())
  )
  or
  exists(MethodCall mc, ConstructedMethod target |
    target = mc.getTarget() and
    target.getUndecoratedName() = "Add" and
    target
        .getDeclaringType()
        .hasFullyQualifiedName("Microsoft.AspNetCore.Mvc.Filters", "FilterCollection") and
    isKnownAuthorizationFilter(target.getTypeArgument(0))
  )
}

private class ControllerMappingCall extends MethodCall {
  ControllerMappingCall() {
    this.getTarget()
        .hasFullyQualifiedName("Microsoft.AspNetCore.Builder",
          "ControllerEndpointRouteBuilderExtensions",
          ["MapControllers", "MapControllerRoute", "MapDefaultControllerRoute"])
  }

  /** Holds if `RequireAuthorization()` is called on the result of this mapping. */
  predicate requiresAuthorization() {
    exists(MethodCall ra |
      ra.getTarget().getUndecoratedName() = "RequireAuthorization" and
      DataFlow::localExprFlow(this, [ra.getQualifier(), ra.getArgument(0)])
    )
  }
}

/** Holds if `e` is a policy builder expression that requires an authenticated user. */
private predicate requiresAuthenticatedUser(Expr e) {
  e.(MethodCall)
      .getTarget()
      .hasFullyQualifiedName("Microsoft.AspNetCore.Authorization", "AuthorizationPolicyBuilder",
        "RequireAuthenticatedUser")
  or
  exists(MethodCall mc, Expr source |
    mc = e and
    mc.getTarget()
        .getDeclaringType()
        .hasFullyQualifiedName("Microsoft.AspNetCore.Authorization", "AuthorizationPolicyBuilder") and
    DataFlow::localExprFlow(source, mc.getQualifier()) and
    requiresAuthenticatedUser(source)
  )
}

/** Holds if `e` is an authorization policy that requires an authenticated user. */
private predicate isEnforcingPolicy(Expr e) {
  e.(PropertyAccess)
      .getTarget()
      .hasFullyQualifiedName("Microsoft.AspNetCore.Authorization", "AuthorizationOptions",
        "DefaultPolicy")
  or
  exists(MethodCall build |
    build = e and
    build
        .getTarget()
        .hasFullyQualifiedName("Microsoft.AspNetCore.Authorization", "AuthorizationPolicyBuilder",
          "Build") and
    requiresAuthenticatedUser(build.getQualifier())
  )
  or
  exists(Expr source |
    DataFlow::localExprFlow(source, e) and
    source != e and
    isEnforcingPolicy(source)
  )
}

private predicate hasEnforcingFallbackPolicy() {
  exists(AssignableDefinition def |
    def.getTarget()
        .(Property)
        .hasFullyQualifiedName("Microsoft.AspNetCore.Authorization", "AuthorizationOptions",
          "FallbackPolicy") and
    def.getSource().fromSource() and
    isEnforcingPolicy(def.getSource())
  )
}

/**
 * Holds if the application configures authorization globally, for example by registering an
 * `AuthorizeFilter` or a global `[Authorize]` filter, calling `RequireAuthorization()` on every
 * controller endpoint mapping, or setting an enforcing authorization `FallbackPolicy`.
 *
 * This assumes that a database holds a single application. A mapping only counts when no other
 * controller endpoint mapping of the database lacks `RequireAuthorization()`.
 */
predicate hasGlobalAuthorizationPolicy() {
  hasGlobalAuthorizationFilter()
  or
  exists(ControllerMappingCall m | m.requiresAuthorization()) and
  not exists(ControllerMappingCall m | not m.requiresAuthorization())
  or
  hasEnforcingFallbackPolicy()
}
