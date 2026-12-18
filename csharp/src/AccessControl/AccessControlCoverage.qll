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
      .regexpMatch("(.*_)?(update|delete|remove|edit|modify|change|set|save|cancel|create|add|insert)(_.*)?")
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
 * Only modeled identity types and authentication or authorization APIs qualify.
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
    this.(MethodCall)
        .getTarget()
        .getAnUltimateImplementee*()
        .hasFullyQualifiedName("Microsoft.AspNetCore.Authorization", "IAuthorizationService",
          "AuthorizeAsync")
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

private Attribute getAttributeUsage(Class type) {
  result = type.getAnAttribute() and
  result.getType().hasFullyQualifiedName("System", "AttributeUsageAttribute")
}

private predicate isInheritable(Attribute attribute) {
  not exists(Class type |
    type = getAnUnboundBaseClass*(attribute.getType()) and
    getAttributeUsage(type).getNamedArgument("Inherited").getValue() = "false" and
    not exists(Class nearer |
      nearer = getAnUnboundBaseClass*(attribute.getType()) and
      type = getAnUnboundBaseClass+(nearer) and
      exists(getAttributeUsage(nearer))
    )
  )
}

/**
 * Gets an attribute that applies to `m`: directly, via an overridden method, or via its
 * exposing controller or a base class.
 */
Attribute getAnApplicableAttribute(ActionMethod m, Class controller) {
  result = m.getOverridee*().getAnAttribute() and
  (
    not m instanceof WcfServiceOperation
    or
    m.getOverridee*().getDeclaringType() instanceof Class and
    not m.getOverridee*().getDeclaringType() instanceof Interface
  ) and
  (result.getTarget() = m or isInheritable(result))
  or
  result = getAnUnboundBaseClass*(controller).getAnAttribute() and
  (result.getTarget() = controller or isInheritable(result))
}

/** Gets a concrete classic controller exposing `action`. */
Class getAnExposingClassicController(Method action, string ns) {
  result.hasMember(action) and
  not result.isAbstract() and
  not action.isAbstract() and
  (
    ns = "System.Web.Mvc" and
    result instanceof SystemWebMvc::Controller and
    action = any(SystemWebMvc::Controller c).getAnActionMethod()
    or
    ns = "System.Web.Http" and
    result instanceof SystemWebHttp::ApiController and
    action = any(SystemWebHttp::ApiController c).getAnActionMethod()
  )
}

/** Gets a controller exposing `action`, including inherited actions. */
Class getAnExposingController(ActionMethod action) {
  result.(MicrosoftAspNetCoreMvcController).getAnActionMethod() = action
  or
  result = getAnExposingClassicController(action, _)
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
  exists(getAnExposingClassicController(action, ns))
}

private predicate delegatesClassicAuthentication(Method method) {
  method.hasName(["AuthorizeCore", "IsAuthorized"]) and
  exists(MethodCall call, Method base |
    base = method.getOverridee() and
    call.getTarget() = base and
    call.getQualifier() instanceof BaseAccess and
    (
      method.getExpressionBody() = call
      or
      exists(ReturnStmt ret, BlockStmt body |
        method.getBody() = body and
        ret = body.getAStmt() and
        not exists(Stmt other | other = body.getAStmt() and other != ret) and
        ret.getExpr() = call
      )
    ) and
    forall(Parameter parameter | parameter = base.getAParameter() |
      call.getArgumentForParameter(parameter).stripImplicit().(ParameterRead).getTarget() =
        method.getParameter(parameter.getPosition())
    )
  )
}

private predicate preservesClassicAuthorization(ValueOrRefType type) {
  not exists(Method method |
    type.getABaseType*() = method.getDeclaringType() and
    isAuthorizeAttributeType(method.getOverridee+().getDeclaringType()) and
    method
        .hasName([
            "AuthorizeCore", "IsAuthorized", "OnAuthorization", "OnAuthorizationAsync",
            "HandleUnauthorizedRequest"
          ]) and
    not delegatesClassicAuthentication(method)
  )
}

private predicate isAuthenticatedPrincipalDemand(Attribute attribute) {
  attribute
      .getType()
      .hasFullyQualifiedName("System.Security.Permissions", "PrincipalPermissionAttribute") and
  attribute.getConstructorArgument(0).stripImplicit().(MemberAccess).getTarget().hasName("Demand") and
  not attribute.getNamedArgument("Authenticated").getValue() = "false" and
  not attribute.getNamedArgument("Unrestricted").getValue() = "true"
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
    (
      isCoreAction(action) and coreAttributeRequiresAuthentication(a)
      or
      not isCoreAction(action) and preservesClassicAuthorization(a.getType())
    )
  )
  or
  not isCoreAction(action) and isAuthenticatedPrincipalDemand(a)
}

private predicate isClassicAuthorizationOverride(ActionMethod action, Attribute attribute) {
  exists(string ns |
    ns = ["System.Web.Mvc", "System.Web.Http"] and
    actionUsesFramework(action, ns) and
    attribute.getType().getABaseType*().hasFullyQualifiedName(ns, "OverrideAuthorizationAttribute")
  )
}

/** Holds if a modeled authorization attribute remains effective on this action. */
predicate hasEffectiveAuthorizationAttribute(ActionMethod action, Class controller) {
  exists(Attribute attribute |
    attribute = getAnApplicableAttribute(action, controller) and
    isAuthorizationAttribute(action, attribute) and
    not hasLegacyCoreAnonymousFilter(action) and
    (
      attribute.getTarget() instanceof Method
      or
      isAuthenticatedPrincipalDemand(attribute)
      or
      not exists(Attribute override |
        override = getAnApplicableAttribute(action, controller) and
        override.getTarget() instanceof Method and
        isClassicAuthorizationOverride(action, override)
      )
    )
  )
}

private predicate isCoreAuthorizeType(Class type) {
  type.hasFullyQualifiedName("Microsoft.AspNetCore.Authorization", "AuthorizeAttribute")
}

private predicate preservesDefaultAuthorizePolicy(Constructor ctor) {
  isCoreAuthorizeType(ctor.getDeclaringType()) and ctor.getNumberOfParameters() = 0
  or
  not isCoreAuthorizeType(ctor.getDeclaringType()) and
  not exists(MethodCall call | call.getEnclosingCallable() = ctor and not call.isImplicit()) and
  not exists(PropertyWrite write |
    write.getEnclosingCallable() = ctor and
    isCoreAuthorizeType(write.getProperty().getDeclaringType()) and
    write.getProperty().hasName(["Policy", "Roles"])
  ) and
  preservesDefaultAuthorizePolicy(ctor.getInitializer().getTarget())
}

private predicate isAbsentAuthorizationValue(Expr expression) {
  expression.stripImplicit() instanceof NullLiteral or
  getStringConstant(expression).regexpMatch("(?U)\\s*")
}

private predicate usesDefaultAuthorizePolicy(Attribute attribute) {
  forall(Expr roles | roles = attribute.getNamedArgument("Roles") |
    isAbsentAuthorizationValue(roles)
  ) and
  (
    isCoreAuthorizeType(attribute.getType()) and
    forall(Expr policy | policy = getAttributePolicyArgument(attribute) |
      isAbsentAuthorizationValue(policy)
    )
    or
    not isCoreAuthorizeType(attribute.getType()) and
    forall(Expr policy | policy = attribute.getNamedArgument("Policy") |
      isAbsentAuthorizationValue(policy)
    ) and
    (
      not exists(attribute.getArgument(_)) and
      exists(Constructor ctor |
        ctor = attribute.getType().getAConstructor() and
        ctor.getNumberOfParameters() = 0 and
        preservesDefaultAuthorizePolicy(ctor)
      )
      or
      forex(Constructor ctor | ctor = attribute.getType().getAConstructor() |
        preservesDefaultAuthorizePolicy(ctor)
      )
    )
  )
}

private Expr getAttributePolicyArgument(Attribute attribute) {
  result = attribute.getNamedArgument("Policy")
  or
  isCoreAuthorizeType(attribute.getType()) and
  not exists(attribute.getNamedArgument("Policy")) and
  result = attribute.getConstructorArgument(0)
}

private predicate coreAttributeRequiresAuthentication(Attribute attribute) {
  exists(Expr argument |
    argument = getAttributePolicyArgument(attribute) and
    not isAbsentAuthorizationValue(argument) and
    namedPolicyRequiresAuthentication(getStringConstant(argument))
  )
  or
  usesDefaultAuthorizePolicy(attribute) and defaultPolicyRequiresAuthentication()
}

private string getStringConstant(Expr expression) {
  expression.getType() instanceof StringType and result = expression.getValue()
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
    m.getOverridee*()
        .getAnAttribute()
        .getType()
        .getABaseType*()
        .hasFullyQualifiedName(ns, attributeName)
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
 * Holds if `m` is a classic Web API action without an explicit HTTP method attribute.
 */
private predicate usesWebApiVerbConvention(ActionMethod m) {
  m = any(SystemWebHttp::ApiController c).getAnActionMethod() and
  not hasHttpAttribute(m,
    [
      "HttpGetAttribute", "HttpPostAttribute", "HttpPutAttribute", "HttpDeleteAttribute",
      "HttpPatchAttribute", "HttpHeadAttribute", "HttpOptionsAttribute", "AcceptVerbsAttribute"
    ])
}

bindingset[verbPrefix]
private predicate hasVerbPrefix(ActionMethod m, string verbPrefix) {
  m.getName().toLowerCase().matches(verbPrefix + "%")
}

/** Holds if classic Web API selects a mutating verb by prefix or defaults the action to POST. */
private predicate hasMutatingWebApiVerb(ActionMethod m) {
  usesWebApiVerbConvention(m) and
  (
    hasVerbPrefix(m, ["post", "put", "patch", "delete"])
    or
    not hasVerbPrefix(m, ["get", "head", "options"])
  )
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
  hasMutatingWebApiVerb(m)
}

/** Holds if an HTTP method attribute or framework convention selects GET. */
predicate hasHttpGet(ActionMethod m) {
  hasHttpAttribute(m, "HttpGetAttribute")
  or
  hasAcceptedVerb(m, "get")
  or
  usesWebApiVerbConvention(m) and hasVerbPrefix(m, "get")
}

private predicate isViewResult(Expr e) {
  e.getType()
      .(ValueOrRefType)
      .hasFullyQualifiedName(["Microsoft.AspNetCore.Mvc", "System.Web.Mvc"],
        ["ViewResult", "PartialViewResult", "ViewResultBase"])
}

private predicate isViewOrErrorResult(Expr e) {
  isViewResult(e)
  or
  e.getType()
      .(ValueOrRefType)
      .hasFullyQualifiedName("Microsoft.AspNetCore.Mvc",
        ["NotFoundResult", "NotFoundObjectResult", "BadRequestResult", "BadRequestObjectResult"])
  or
  e.getType().(ValueOrRefType).hasFullyQualifiedName("System.Web.Mvc", "HttpNotFoundResult")
  or
  e.getType().(ValueOrRefType).hasFullyQualifiedName("System.Web.Mvc", "HttpStatusCodeResult") and
  e.(ObjectCreation).getArgument(0).getIntValue() = [400 .. 599]
}

private predicate writesPresentationData(Assignment assignment) {
  exists(PropertyRead read, string propertyName |
    read.getProperty()
        .hasFullyQualifiedName(["Microsoft.AspNetCore.Mvc", "System.Web.Mvc"],
          ["Controller", "ControllerBase"], propertyName) and
    (
      propertyName = "ViewData" and
      DataFlow::localExprFlow(read, assignment.getLeftOperand().(IndexerWrite).getQualifier())
      or
      propertyName = "ViewBag" and
      DataFlow::localExprFlow(read, assignment.getLeftOperand().(DynamicMemberWrite).getQualifier())
    )
  )
}

/**
 * Holds if `m` appears to display a view, such as the `GET` action that shows
 * an edit or delete form. Calls suggesting a write count even when they are
 * nested inside a local initializer or a return expression.
 */
predicate isReadOnlyViewAction(ActionMethod m) {
  not exists(ExprStmt s |
    s.getEnclosingCallable() = m and not writesPresentationData(s.getExpr().(Assignment))
  ) and
  not exists(Assignment write |
    write.getEnclosingCallable() = m and
    write.getLeftOperand() instanceof AssignableMemberAccess and
    not writesPresentationData(write)
  ) and
  not exists(MethodCall call, string name |
    call.getEnclosingCallable() = m and
    name = call.getTarget().getUndecoratedName() and
    (
      hasStateChangingWord(name) or
      splitWords(name).regexpMatch("(.*_)?(upsert|persist|commit|write)(_.*)?")
    )
  ) and
  (
    isViewResult(m.getExpressionBody())
    or
    exists(ReturnStmt r | r.getEnclosingCallable() = m and isViewResult(r.getExpr())) and
    forall(ReturnStmt r | r.getEnclosingCallable() = m | isViewOrErrorResult(r.getExpr()))
  )
}

/**
 * Holds if the name of `m` indicates that it is part of an authentication flow, such as
 * logging in, registering or resetting a password, which is expected to be reachable
 * anonymously.
 */
predicate isAuthenticationFlow(ActionMethod m) {
  splitWords(m.getName())
      .regexpMatch("((external|two_factor)_)?(log_?in|log_?on|log_?out|log_?off|sign_?in|sign_?up|sign_?out|register|authenticate|forgot_password)(_async|_confirmation|_callback)?")
  or
  splitWords(m.getName())
      .regexpMatch("(reset|confirm|verify)_(password|e_?mail|phone(_number)?|account)(_.*)?")
  or
  splitWords(m.getName())
      .regexpMatch("(((get|create|issue|refresh|request)_)?((access|refresh|auth|bearer|jwt)_)?token|((external_login|oauth|openid_connect|authentication)_)?callback)(_async)?|challenge|error")
}

private predicate alwaysExecutes(Expr expression) {
  expression.getControlFlowNode().postDominates(expression.getEnclosingCallable().getEntryPoint())
}

private predicate isClassicWebApiConfigure(MethodCall register) {
  register.getTarget().hasFullyQualifiedName("System.Web.Http", "GlobalConfiguration", "Configure")
}

private Callable getClassicWebApiCallback(MethodCall register) {
  isClassicWebApiConfigure(register) and
  (
    result = register.getArgument(0).stripImplicit().(AnonymousFunctionExpr)
    or
    result = register.getArgument(0).(DelegateCreation).getArgument().(MethodAccess).getTarget()
  )
}

private predicate hasStartupCaller(Callable callable) {
  exists(Method method | method = callable |
    method.isPublic() and method.hasName(["Configure", "ConfigureServices"])
    or
    method.hasName("Application_Start")
    or
    method.isStatic() and method.hasName(["Main", "<Main>$"])
  )
  or
  hasRegistrationInCallChain(callable) and
  (
    exists(Call call |
      call.getTarget() = callable and hasStartupCaller(call.getEnclosingCallable())
    )
    or
    exists(MethodCall register |
      callable = getClassicWebApiCallback(register) and
      hasStartupCaller(register.getEnclosingCallable())
    )
  )
}

private predicate mayRunConditionally(Callable callable) {
  exists(Call call |
    call.getTarget() = callable and
    hasRegistrationInCallChain(callable)
  |
    hasStartupCaller(call.getEnclosingCallable()) and
    (not alwaysExecutes(call) or mayRunConditionally(call.getEnclosingCallable()))
  )
  or
  exists(MethodCall register | callable = getClassicWebApiCallback(register) |
    hasStartupCaller(register.getEnclosingCallable()) and
    (not alwaysExecutes(register) or mayRunConditionally(register.getEnclosingCallable()))
  )
}

private predicate hasRegistrationInCallChain(Callable callable) {
  exists(MethodCall call |
    call.getEnclosingCallable() = callable and
    (
      call.getTarget()
          .getParameter(0)
          .getType()
          .hasFullyQualifiedName("Microsoft.Extensions.DependencyInjection", "IServiceCollection")
      or
      call.getTarget()
          .getDeclaringType()
          .hasFullyQualifiedName(["System.Web.Mvc", "System.Web.Http.Filters"],
            ["GlobalFilterCollection", "HttpFilterCollection"]) and
      call.getTarget().getUndecoratedName() = ["Add", "Insert"]
      or
      isClassicWebApiConfigure(call)
    )
  )
  or
  exists(Call call |
    call.getEnclosingCallable() = callable and hasRegistrationInCallChain(call.getTarget())
  )
}

private predicate alwaysRegisters(MethodCall registration) {
  alwaysExecutes(registration) and
  hasStartupCaller(registration.getEnclosingCallable()) and
  not mayRunConditionally(registration.getEnclosingCallable())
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

private MethodCall getMvcOptionsRegistration(Expr options) {
  exists(AnonymousFunctionExpr configure, Parameter parameter |
    (
      result
          .getTarget()
          .hasFullyQualifiedName("Microsoft.Extensions.DependencyInjection",
            "MvcServiceCollectionExtensions",
            ["AddControllers", "AddControllersWithViews", "AddMvc"])
      or
      isUnnamedOptionsRegistration(result)
    ) and
    configure = result.getAnArgument().stripImplicit() and
    parameter = configure.getParameter(0) and
    parameter.getType().hasFullyQualifiedName("Microsoft.AspNetCore.Mvc", "MvcOptions") and
    getSingleLocalValue(options).(ParameterRead).getTarget() = parameter and
    not registersOnDetachedServices(result)
  )
}

private predicate flowsIntoRegistration(Expr source, Expr receiver) {
  DataFlow::localExprFlow(source, receiver)
  or
  exists(MethodCall call, Parameter parameter |
    parameter = call.getTarget().getAParameter() and
    alwaysExecutes(call) and
    flowsIntoRegistration(source, call.getArgumentForParameter(parameter)) and
    DataFlow::localFlow(DataFlow::parameterNode(parameter), DataFlow::exprNode(receiver))
  )
}

private predicate registersOnDetachedServices(MethodCall register) {
  exists(ObjectCreation creation |
    creation
        .getObjectType()
        .hasFullyQualifiedName("Microsoft.Extensions.DependencyInjection", "ServiceCollection") and
    flowsIntoRegistration(creation, [register.getQualifier(), register.getArgument(0)])
  )
}

private predicate isClassicWebApiConfiguration(Expr configuration) {
  exists(PropertyRead singleton |
    singleton
        .getProperty()
        .hasFullyQualifiedName("System.Web.Http", "GlobalConfiguration", "Configuration") and
    flowsIntoRegistration(singleton, configuration)
  )
  or
  exists(MethodCall register, Parameter parameter |
    alwaysRegisters(register) and
    parameter = getClassicWebApiCallback(register).getParameter(0) and
    DataFlow::localFlow(DataFlow::parameterNode(parameter), DataFlow::exprNode(configuration))
  )
}

private PropertyRead getCoreFilterCollection(MethodCall call) {
  result.getProperty().hasFullyQualifiedName("Microsoft.AspNetCore.Mvc", "MvcOptions", "Filters") and
  DataFlow::localExprFlow(result, call.getQualifier())
}

private predicate isClassicGlobalFilterReceiver(MethodCall call) {
  exists(PropertyRead filters |
    (
      filters.getProperty().hasFullyQualifiedName("System.Web.Mvc", "GlobalFilters", "Filters")
      or
      filters.getProperty().hasFullyQualifiedName("System.Web.Http", "HttpConfiguration", "Filters") and
      isClassicWebApiConfiguration(filters.getQualifier())
    ) and
    flowsIntoRegistration(filters, call.getQualifier())
  )
}

private predicate isGlobalFilterReceiver(MethodCall call) {
  isClassicGlobalFilterReceiver(call)
  or
  exists(getMvcOptionsRegistration(getCoreFilterCollection(call).getQualifier()))
}

private predicate sharesGlobalFilterCollection(MethodCall add, MethodCall change) {
  getCoreFilterCollection(add) = getCoreFilterCollection(change)
  or
  exists(Parameter options |
    DataFlow::localFlow(DataFlow::parameterNode(options),
      DataFlow::exprNode(getCoreFilterCollection(add).getQualifier())) and
    DataFlow::localFlow(DataFlow::parameterNode(options),
      DataFlow::exprNode(getCoreFilterCollection(change).getQualifier()))
  )
  or
  isClassicGlobalFilterReceiver(add) and
  isClassicGlobalFilterReceiver(change) and
  add.getQualifier().getType() = change.getQualifier().getType()
}

private predicate mayRemoveAuthorizationFilter(MethodCall add, ObjectCreation filter) {
  exists(MethodCall change |
    change.getTarget().hasName("Remove") and
    DataFlow::localExprFlow(filter, change.getArgument(0)) and
    change.reachableFrom(add) and
    sharesGlobalFilterCollection(add, change)
  )
}

private predicate mayClearOrRemoveIndexedFilter(MethodCall add) {
  exists(MethodCall clear |
    clear.getTarget().hasName(["Clear", "RemoveAt"]) and
    clear.reachableFrom(add) and
    sharesGlobalFilterCollection(add, clear)
  )
}

private predicate isKnownAuthorizationFilter(ValueOrRefType t) {
  t.getABaseType*()
      .hasFullyQualifiedName("Microsoft.AspNetCore.Mvc.Authorization", "AuthorizeFilter")
  or
  isAuthorizeAttributeType(t.getABaseType*()) and preservesClassicAuthorization(t)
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
      namedPolicyRequiresAuthentication(getStringConstant(filter.getArgument(0)))
    )
  else isKnownAuthorizationFilter(filter.getObjectType())
}

private ValueOrRefType getAddedFilterType(MethodCall add) {
  add.getTarget().getUndecoratedName() = "Add" and
  add.getTarget()
      .getDeclaringType()
      .hasFullyQualifiedName("Microsoft.AspNetCore.Mvc.Filters", "FilterCollection") and
  result =
    [
      add.getTarget().(ConstructedMethod).getTypeArgument(0),
      getSingleLocalValue(add.getArgument(0)).(TypeofExpr).getTypeAccess().getType()
    ]
}

private predicate definitelyRemovesFilter(MethodCall add, ObjectCreation filter) {
  exists(MethodCall remove, Parameter options |
    remove.getTarget().hasName("Remove") and
    filter = getSingleLocalValue(remove.getArgument(0)) and
    filter = getSingleLocalValue(add.getAnArgument()) and
    isAlwaysFollowedBy(add, remove) and
    getSingleLocalValue(add.getQualifier()) = getCoreFilterCollection(add) and
    getSingleLocalValue(remove.getQualifier()) = getCoreFilterCollection(remove) and
    options =
      getSingleLocalValue(getCoreFilterCollection(add).getQualifier()).(ParameterRead).getTarget() and
    options =
      getSingleLocalValue(getCoreFilterCollection(remove).getQualifier())
          .(ParameterRead)
          .getTarget()
  )
}

private predicate mayRegisterAnonymousCoreFilter(ActionMethod action) {
  exists(MethodCall add, ValueOrRefType type |
    isCoreAction(action) and
    hasStartupCaller(getMvcOptionsRegistration(getCoreFilterCollection(add).getQualifier())
          .getEnclosingCallable()) and
    isFilterCollectionFor(add.getQualifier().getType(), action) and
    add.getTarget().getUndecoratedName() = ["Add", "Insert"] and
    (
      type = getAddedFilterType(add)
      or
      type = add.getAnArgument().stripImplicit().getType()
      or
      exists(ObjectCreation filter |
        type = filter.getObjectType() and DataFlow::localExprFlow(filter, add.getAnArgument())
      )
    ) and
    type.getABaseType*()
        .hasFullyQualifiedName("Microsoft.AspNetCore.Mvc.Authorization", "IAllowAnonymousFilter") and
    not exists(ObjectCreation filter |
      filter.getObjectType() = type and definitelyRemovesFilter(add, filter)
    )
  )
}

private predicate hasLegacyCoreAnonymousFilter(ActionMethod action) {
  mayRegisterAnonymousCoreFilter(action) and
  exists(MethodCall useMvc |
    useMvc
        .getTarget()
        .hasFullyQualifiedName("Microsoft.AspNetCore.Builder", "MvcApplicationBuilderExtensions",
          ["UseMvc", "UseMvcWithDefaultRoute"]) and
    hasStartupCaller(useMvc.getEnclosingCallable())
  )
}

private predicate registersAuthorizationFilter(ActionMethod action, MethodCall add) {
  alwaysExecutes(add) and
  isFilterCollectionFor(add.getQualifier().getType(), action) and
  isGlobalFilterReceiver(add) and
  (
    not isCoreAction(action) and alwaysRegisters(add)
    or
    getCoreFilterCollection(add) = getSingleLocalValue(add.getQualifier()) and
    alwaysRegisters(getMvcOptionsRegistration(getCoreFilterCollection(add).getQualifier()))
  ) and
  not mayClearOrRemoveIndexedFilter(add) and
  (
    exists(ObjectCreation filter |
      add.getTarget().getUndecoratedName() = ["Add", "Insert"] and
      filterRequiresAuthentication(filter, action) and
      filter = getSingleLocalValue(add.getAnArgument()) and
      not mayRemoveAuthorizationFilter(add, filter)
    )
    or
    getAddedFilterType(add)
        .hasFullyQualifiedName("Microsoft.AspNetCore.Mvc.Authorization", "AuthorizeFilter") and
    defaultPolicyRequiresAuthentication()
  )
}

/** Holds if a modeled authorization filter is effective in the global filter collection. */
private predicate hasGlobalAuthorizationFilter(ActionMethod action) {
  exists(MethodCall add | registersAuthorizationFilter(action, add)) and
  not mayRegisterAnonymousCoreFilter(action)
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

private predicate localValueFlows(Expr source, Expr use, boolean definite) {
  definite = true and source = getSingleLocalValue(use)
  or
  definite = false and DataFlow::localExprFlow(source, use)
}

private predicate flowsFromMapping(ControllerMappingCall mapping, Expr builder, boolean definite) {
  localValueFlows(mapping, builder, definite)
  or
  exists(EndpointAuthorizationConventionCall convention |
    flowsFromMapping(mapping, convention.getBuilder(), definite) and
    localValueFlows(convention, builder, definite)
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
  private EndpointAuthorizationConventionCall getAuthorizationConvention(
    string name, boolean definite
  ) {
    result.getTarget().getUndecoratedName() = name and
    flowsFromMapping(this, result.getBuilder(), definite)
  }

  /** Holds if anonymous endpoint metadata can apply to this mapping. */
  predicate mayAllowAnonymous() { exists(this.getAuthorizationConvention("AllowAnonymous", false)) }

  /** Holds if any explicit authorization metadata can replace fallback policy on this mapping. */
  predicate maySelectPolicy() {
    exists(this.getAuthorizationConvention("RequireAuthorization", false))
  }

  /** Holds if a policy requiring authentication is applied on every normal path from the mapping. */
  predicate requiresAuthorization() {
    exists(EndpointAuthorizationConventionCall ra |
      ra = this.getAuthorizationConvention("RequireAuthorization", true) and
      (
        ra.getTarget().getNumberOfParameters() = 1 and defaultPolicyRequiresAuthentication()
        or
        exists(Expr argument |
          argument = ra.getArgumentForParameter(ra.getTarget().getParameter(1)) and
          (
            isEnforcingPolicy(argument) or
            namedPolicyRequiresAuthentication(getStringConstant([
                  argument, argument.(ArrayCreation).getInitializer().getAnElement()
                ]))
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
predicate hasAnonymousControllerMapping(ActionMethod action, Class controller) {
  isCoreAction(action) and
  exists(ControllerMappingCall mapping |
    mapping.mayAllowAnonymous() and
    not exists(string mappedArea, Parameter areaName |
      mapping.getTarget().hasName("MapAreaControllerRoute") and
      areaName = mapping.getTarget().getAParameter() and
      areaName.hasName("areaName") and
      mappedArea = getStringConstant(mapping.getArgumentForParameter(areaName)).toLowerCase() and
      forex(Attribute area |
        area = getAnApplicableAttribute(action, controller) and
        area.getType().hasFullyQualifiedName("Microsoft.AspNetCore.Mvc", "AreaAttribute")
      |
        exists(string actionArea |
          actionArea = getStringConstant(area.getConstructorArgument(0)).toLowerCase() and
          actionArea != mappedArea
        )
      )
    )
  )
}

private predicate isPolicyBuilderCall(MethodCall call, string methodName) {
  call.getTarget()
      .hasFullyQualifiedName("Microsoft.AspNetCore.Authorization", "AuthorizationPolicyBuilder",
        methodName)
}

private predicate reachesPolicyBuilder(Expr origin, Expr receiver) {
  origin = getSingleLocalValue(receiver)
  or
  exists(MethodCall call |
    isPolicyBuilderCall(call,
      [
        "RequireAuthenticatedUser", "RequireRole", "RequireClaim", "RequireAssertion",
        "RequireUserName", "AddAuthenticationSchemes", "AddRequirements"
      ]) and
    reachesPolicyBuilder(origin, call.getQualifier()) and
    call = getSingleLocalValue(receiver)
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

private Expr getSingleLocalValue(Expr use) {
  result = use.stripImplicit() and not result instanceof LocalVariableRead
  or
  result = getSingleLocalValue(getSingleLocalInitializer(use.stripImplicit()))
}

private predicate authorizationCallbackRequiresUser(AnonymousFunctionExpr configure) {
  exists(Parameter policy, MethodCall require |
    policy = configure.getParameter(0) and
    policy
        .getType()
        .hasFullyQualifiedName("Microsoft.AspNetCore.Authorization", "AuthorizationPolicyBuilder") and
    isPolicyBuilderCall(require, "RequireAuthenticatedUser") and
    reachesPolicyBuilder(any(ParameterRead read | read.getTarget() = policy), require.getQualifier()) and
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

// Keep the control-flow relation specialized to each caller's candidate expressions.
pragma[inline]
private predicate isAlwaysFollowedBy(Expr before, Expr after) {
  before.getEnclosingCallable() = after.getEnclosingCallable() and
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
    getSingleLocalValue(getPolicyReceiver(first)).(ParameterRead).getTarget() = receiver and
    getSingleLocalValue(getPolicyReceiver(second)).(ParameterRead).getTarget() = receiver
  )
  or
  exists(MethodCall register |
    isAuthorizationServiceCall(register, "AddAuthorizationBuilder") and
    authorizationBuilderFlowsFrom(register, getPolicyReceiver(first), true) and
    authorizationBuilderFlowsFrom(register, getPolicyReceiver(second), true)
  )
}

bindingset[name]
private predicate getEffectivePolicyAssignment(string name, Expr site, Expr value) {
  getPolicyAssignment(name, site, value) and
  exists(getPolicyRegistration(site, false)) and
  not exists(Expr later |
    getPolicyAssignment(name, later, _) and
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
  exists(getAuthorizationOptionsRegistration(policy.(PropertyAccess).getQualifier(), true)) and
  forall(Expr value, Expr site |
    getPolicyAssignment("DefaultPolicy", site, value) and exists(getPolicyRegistration(site, false))
  |
    isExplicitEnforcingPolicy(value)
  )
  or
  isEnforcingPolicy(getSingleLocalInitializer(policy))
}

private predicate registersNamedPolicy(MethodCall registration, string name) {
  (
    registration
        .getTarget()
        .hasFullyQualifiedName("Microsoft.AspNetCore.Authorization", "AuthorizationOptions",
          "AddPolicy")
    or
    isAuthorizationBuilderRegistration(registration,
      ["AddPolicy", "AddDefaultPolicy", "AddFallbackPolicy"])
  ) and
  exists(getPolicyRegistration(registration, false)) and
  name = getStringConstant(registration.getArgument(0))
}

private predicate getNamedPolicy(string name, Expr policy) {
  exists(MethodCall registration |
    registersNamedPolicy(registration, name) and
    policy = registration.getArgument(1) and
    not exists(MethodCall later |
      registersNamedPolicy(later, name) and
      sharePolicyReceiver(registration, later) and
      isAlwaysFollowedBy(registration, later)
    )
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

private predicate authorizationBuilderFlowsFrom(MethodCall register, Expr receiver, boolean definite) {
  localValueFlows(register, receiver, definite)
  or
  exists(MethodCall configure |
    isAuthorizationBuilderRegistration(configure,
      [
        "SetDefaultPolicy", "SetFallbackPolicy", "AddPolicy", "AddDefaultPolicy",
        "AddFallbackPolicy"
      ]) and
    authorizationBuilderFlowsFrom(register, configure.getQualifier(), definite) and
    localValueFlows(configure, receiver, definite)
  )
}

private predicate isUnnamedOptionsRegistration(MethodCall registration) {
  registration
      .getTarget()
      .getDeclaringType()
      .hasFullyQualifiedName("Microsoft.Extensions.DependencyInjection",
        "OptionsServiceCollectionExtensions") and
  registration.getTarget().getUndecoratedName() = ["Configure", "PostConfigure"] and
  registration.getTarget().getNumberOfParameters() = 2
}

private MethodCall getAuthorizationOptionsRegistration(Expr receiver, boolean definite) {
  exists(AnonymousFunctionExpr configure, ParameterRead options |
    (
      isAuthorizationServiceCall(result, "AddAuthorization")
      or
      isUnnamedOptionsRegistration(result)
    ) and
    hasStartupCaller(result.getEnclosingCallable()) and
    not registersOnDetachedServices(result) and
    configure = result.getAnArgument().stripImplicit() and
    options.getTarget() = configure.getParameter(0) and
    options
        .getType()
        .hasFullyQualifiedName("Microsoft.AspNetCore.Authorization", "AuthorizationOptions") and
    localValueFlows(options, receiver, definite)
  )
}

private MethodCall getPolicyRegistration(Expr site, boolean definite) {
  result = getAuthorizationOptionsRegistration(getPolicyReceiver(site), definite)
  or
  isAuthorizationServiceCall(result, "AddAuthorizationBuilder") and
  hasStartupCaller(result.getEnclosingCallable()) and
  not registersOnDetachedServices(result) and
  authorizationBuilderFlowsFrom(result, site.(MethodCall).getQualifier(), definite)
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
    alwaysRegisters(getPolicyRegistration(site, true)) and
    alwaysExecutes(site)
  ) and
  forall(Expr value | getEffectivePolicyAssignment("FallbackPolicy", _, value) |
    isEnforcingPolicy(value)
  ) and
  forex(ControllerMappingCall m | any() | hasASPNetCoreAuthorizationMiddleware(m))
}

/** Holds if the effective endpoint metadata can rely on the enforcing fallback policy. */
predicate hasFallbackAuthorizationPolicy(ActionMethod action, Class controller) {
  isCoreAction(action) and
  hasEnforcingFallbackPolicy() and
  not getAnApplicableAttribute(action, controller)
      .getType()
      .getABaseType*()
      .hasFullyQualifiedName("Microsoft.AspNetCore.Authorization", "IAuthorizeData") and
  not exists(ControllerMappingCall m | m.maySelectPolicy() and not m.requiresAuthorization())
}

/**
 * Holds if the application configures authorization globally, for example by registering an
 * `AuthorizeFilter` or a global `[Authorize]` filter, calling `RequireAuthorization()` on every
 * controller endpoint mapping.
 *
 * This assumes that a database holds a single application. A mapping only counts when no other
 * controller endpoint mapping of the database lacks `RequireAuthorization()`.
 */
predicate hasGlobalAuthorizationPolicy(ActionMethod action, Class controller) {
  hasGlobalAuthorizationFilter(action) and
  not isClassicAuthorizationOverride(action, getAnApplicableAttribute(action, controller))
  or
  isCoreAction(action) and
  (
    exists(ControllerMappingCall m | m.requiresAuthorization()) and
    not exists(ControllerMappingCall m | not m.requiresAuthorization())
  )
}
