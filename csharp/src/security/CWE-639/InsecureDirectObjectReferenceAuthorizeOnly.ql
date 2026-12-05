/**
 * @name Insecure direct object reference protected only by authentication
 * @description A state-changing action that selects a resource by a user-supplied ID and is
 *              protected only by a default `[Authorize]` attribute, without checking that the
 *              current user owns the resource or has a privileged role, lets any
 *              authenticated user modify or delete other users' resources.
 * @kind problem
 * @problem.severity warning
 * @security-severity 8.1
 * @precision medium
 * @id githubsecuritylab/cs/insecure-direct-object-reference-authorize-only
 * @tags security
 *       experimental
 *       external/cwe/cwe-639
 *       external/cwe/cwe-862
 */

import csharp
import semmle.code.csharp.frameworks.microsoft.AspNetCore
import semmle.code.csharp.security.auth.ActionMethods
private import semmle.code.csharp.security.auth.MissingFunctionLevelAccessControlQuery as MissingAccessControl

private predicate isServiceContract(ValueOrRefType t) {
  t.getUnboundDeclaration()
      .getAnAttribute()
      .getType()
      .hasFullyQualifiedName(["CoreWCF", "System.ServiceModel"], "ServiceContractAttribute")
}

private predicate isOperationContract(Method m) {
  m.getUnboundDeclaration()
      .getAnAttribute()
      .getType()
      .hasFullyQualifiedName(["CoreWCF", "System.ServiceModel"], "OperationContractAttribute") and
  isServiceContract(m.getDeclaringType())
}

private predicate isCoreWcfService(ValueOrRefType t) {
  exists(MethodCall call |
    call.getTarget()
        .getDeclaringType()
        .getABaseType*()
        .hasFullyQualifiedName("CoreWCF.Configuration", "IServiceBuilder") and
    call.getTarget().getUndecoratedName() = "AddService" and
    (
      call.getTarget().(ConstructedMethod).getTypeArgument(0) = t
      or
      call.getArgument(0).(TypeofExpr).getTypeAccess().getTarget() = t
    )
  )
}

private predicate isCoreWcfContract(Method contract, ValueOrRefType serviceType) {
  isOperationContract(contract) and
  (
    contract
        .getUnboundDeclaration()
        .getAnAttribute()
        .getType()
        .hasFullyQualifiedName("CoreWCF", "OperationContractAttribute")
    or
    contract
        .getDeclaringType()
        .getUnboundDeclaration()
        .getAnAttribute()
        .getType()
        .hasFullyQualifiedName("CoreWCF", "ServiceContractAttribute")
    or
    isCoreWcfService(serviceType)
  )
}

private predicate isCurrentCoreWcfMethod(Method m, Class serviceType) {
  serviceType.getBaseClass*().getUnboundDeclaration() = m.getDeclaringType().getUnboundDeclaration() and
  not exists(Method overriding |
    overriding.getOverridee+().getUnboundDeclaration() = m.getUnboundDeclaration() and
    serviceType.getBaseClass*().getUnboundDeclaration() =
      overriding.getDeclaringType().getUnboundDeclaration()
  )
}

// An unbound mapping cannot distinguish multiple instantiations of the same interface.
private predicate hasSingleContractInstance(Class serviceType, Method contract) {
  not exists(Interface first, Interface second |
    first = serviceType.getABaseType+() and
    second = serviceType.getABaseType+() and
    first != second and
    first.getUnboundDeclaration() = contract.getDeclaringType().getUnboundDeclaration() and
    second.getUnboundDeclaration() = first.getUnboundDeclaration()
  )
}

private predicate implementsCoreWcfContract(Method m, Class serviceType) {
  exists(Class owner, Class mappingOwner, Method implementation, Method contract |
    owner = serviceType.getBaseClass*() and
    contract = implementation.getImplementee(mappingOwner) and
    (
      mappingOwner = owner
      or
      // Constructed types may only have a mapping on their source declaration.
      mappingOwner = owner.getUnboundDeclaration() and
      (owner = serviceType or hasSingleContractInstance(serviceType, contract))
    ) and
    m.getOverridee*().getUnboundDeclaration() = implementation.getUnboundDeclaration() and
    isCoreWcfContract(contract, serviceType) and
    // Reimplementation on a derived class replaces an inherited interface mapping.
    not exists(
      Class closer, Class closerMappingOwner, Method otherImplementation, Method otherContract
    |
      closer = serviceType.getBaseClass*() and
      closer.getBaseClass+() = owner and
      (
        closerMappingOwner = closer
        or
        closerMappingOwner = closer.getUnboundDeclaration()
      ) and
      otherContract = otherImplementation.getImplementee(closerMappingOwner) and
      (
        contract = otherContract
        or
        contract.getUnboundDeclaration() = otherContract.getUnboundDeclaration() and
        hasSingleContractInstance(serviceType, contract)
      )
    )
  )
}

private Class getACoreWcfServiceType(Method m) {
  result.fromSource() and
  not result.isAbstract() and
  isCurrentCoreWcfMethod(m, result) and
  (
    isCoreWcfContract(m, result)
    or
    implementsCoreWcfContract(m, result)
  )
}

private class CoreWcfServiceOperation extends ActionMethod {
  CoreWcfServiceOperation() {
    this.fromSource() and
    exists(this.getBody()) and
    exists(getACoreWcfServiceType(this))
  }
}

// Constructed inherited methods do not have a source body.
private class SourceMvcActionMethod extends ActionMethod {
  SourceMvcActionMethod() {
    this.fromSource() and
    exists(this.getBody()) and
    not this.getOverridee*().getAnAttribute() instanceof MicrosoftAspNetCoreMvcNonActionAttribute and
    exists(MicrosoftAspNetCoreMvcController controller |
      this = controller.getAnActionMethod().getUnboundDeclaration()
    )
  }
}

bindingset[s]
private string splitWords(string s) {
  result = s.regexpReplaceAll("([a-z0-9])([A-Z])", "$1_$2").toLowerCase()
}

private predicate isAuthenticationOrAuthorizationType(ValueOrRefType t) {
  splitWords(t.getName().regexpReplaceAll("([A-Z])([A-Z][a-z])", "$1_$2"))
      .regexpMatch("(.*_)?i?(auth(n|z)?|authenticat(e|ed|es|ing|ion|or)|authori[sz](e|ed|er|es|ing|ation))(_.*)?")
}

private predicate isStateChanging(ActionMethod m) {
  m.isEdit()
  or
  splitWords(m.getName())
      .regexpMatch("(.*_)?(update|delete|remove|edit|modify|change|set|save|cancel)(_.*)?")
  or
  m.getAnAttribute()
      .getType()
      .hasFullyQualifiedName(["Microsoft.AspNetCore.Mvc", "System.Web.Mvc", "System.Web.Http"],
        ["HttpPutAttribute", "HttpPatchAttribute", "HttpDeleteAttribute"])
  or
  m.getOverridee*()
      .getAnAttribute()
      .getType()
      .hasFullyQualifiedName(["Microsoft.AspNetCore.Mvc", "System.Web.Mvc", "System.Web.Http"],
        ["HttpPutAttribute", "HttpPatchAttribute", "HttpDeleteAttribute"])
}

private predicate isIdParameter(Parameter p) {
  p.getName().regexpMatch("(?i)(id|idx)")
  or
  p.getName().regexpMatch(".*[a-z0-9](Id|ID|Idx)")
  or
  p.getName().regexpMatch("(?i).*_(id|idx)")
}

private class CurrentUserCheck extends Expr {
  CurrentUserCheck() {
    this instanceof MissingAccessControl::AuthExpr
    or
    this.getType()
        .(ValueOrRefType)
        .getABaseType*()
        .hasFullyQualifiedName("System.Security.Principal", ["IPrincipal", "IIdentity"])
    or
    this.getType()
        .(ValueOrRefType)
        .hasFullyQualifiedName(["CoreWCF", "System.ServiceModel"],
          ["ServiceSecurityContext", "OperationContext"])
    or
    isAuthenticationOrAuthorizationType(this.(Call).getTarget().getDeclaringType())
    or
    isAuthenticationOrAuthorizationType(this.(MemberAccess).getTarget().getDeclaringType())
  }
}

private Callable getAnEnclosingCallable(Expr e) {
  result = e.getEnclosingCallable()
  or
  result = getAnEnclosingCallable(e.getEnclosingCallable().(AnonymousFunctionExpr))
}

private predicate checksCurrentUser(ActionMethod m) {
  exists(Callable c, CurrentUserCheck check |
    m.getAnAuthorizingCallable().calls*(c) and
    c = getAnEnclosingCallable(check)
  )
}

private Class getAnUnboundBaseClass(ValueOrRefType t) {
  result = t.(Class).getBaseClass().getUnboundDeclaration()
}

private Attribute getAnApplicableAttribute(ActionMethod m, ValueOrRefType serviceType) {
  m instanceof CoreWcfServiceOperation and
  (
    result = m.getAnAttribute()
    or
    result = serviceType.getUnboundDeclaration().getAnAttribute()
  )
  or
  not m instanceof CoreWcfServiceOperation and
  (
    result = m.getOverridee*().getAnAttribute()
    or
    result = getAnUnboundBaseClass*(serviceType).getAnAttribute()
  )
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

private Expr getAnEffectivePolicyArgument(Attribute a) {
  result = a.getNamedArgument("Policy")
  or
  not exists(a.getNamedArgument("Policy")) and
  (
    result = a.getNamedArgument("policy")
    or
    result = a.getConstructorArgument(0)
  )
}

private predicate isNullAuthorizationArgument(Expr e) {
  e instanceof NullLiteral
  or
  e instanceof DefaultValueExpr and e.getType().isRefType()
  or
  isNullAuthorizationArgument(e.(CastExpr).getExpr())
  or
  isNullAuthorizationArgument(e.(MemberConstantAccess).getTarget().getInitializer())
}

private predicate isEmptyAuthorizationPolicy(Expr e) {
  isNullAuthorizationArgument(e)
  or
  e.getValue().regexpMatch("[\\s\\p{Z}\\x{0B}\\x{85}]*")
}

private predicate isAuthenticationOnlyAttribute(Attribute a) {
  isAuthorizeAttributeType(a.getType()) and
  not exists(a.getNamedArgument("Users")) and
  not exists(Expr roles |
    roles = a.getNamedArgument("Roles") and
    not isNullAuthorizationArgument(roles)
  ) and
  not exists(Expr policy |
    policy = getAnEffectivePolicyArgument(a) and
    not isEmptyAuthorizationPolicy(policy)
  )
}

private predicate isRestrictingAuthorizationAttribute(ActionMethod m, Attribute a) {
  not isAuthenticationOnlyAttribute(a) and
  not isAllowAnonymousAttributeType(a.getType()) and
  (
    not m instanceof CoreWcfServiceOperation
    or
    not isAuthorizeAttributeType(a.getType())
    or
    a.getType().hasFullyQualifiedName("Microsoft.AspNetCore.Authorization", "AuthorizeAttribute")
  ) and
  exists(ValueOrRefType t |
    t = a.getType().getABaseType*() and
    (
      isAuthenticationOrAuthorizationType(t)
      or
      t.getName().regexpMatch("(?i).*(permission|principal|role).*")
    )
  )
}

private predicate isProtectedOnlyByAuthentication(ActionMethod m) {
  exists(ValueOrRefType serviceType |
    (
      m instanceof CoreWcfServiceOperation and
      serviceType = getACoreWcfServiceType(m)
      or
      not m instanceof CoreWcfServiceOperation and
      (
        exists(MicrosoftAspNetCoreMvcController controller |
          serviceType = controller and
          m = controller.getAnActionMethod().getUnboundDeclaration()
        )
        or
        not exists(MicrosoftAspNetCoreMvcController controller |
          m = controller.getAnActionMethod().getUnboundDeclaration()
        ) and
        serviceType = m.getDeclaringType()
      )
    ) and
    exists(Attribute a |
      a = getAnApplicableAttribute(m, serviceType) and
      isAuthenticationOnlyAttribute(a) and
      (
        not m instanceof CoreWcfServiceOperation
        or
        a.getType()
            .hasFullyQualifiedName("Microsoft.AspNetCore.Authorization", "AuthorizeAttribute")
      )
    ) and
    not isRestrictingAuthorizationAttribute(m, getAnApplicableAttribute(m, serviceType)) and
    (
      m instanceof CoreWcfServiceOperation
      or
      not isAllowAnonymousAttributeType(getAnApplicableAttribute(m, serviceType).getType())
    )
  )
}

from ActionMethod m
where
  isStateChanging(m) and
  isIdParameter(m.getAParameter()) and
  isProtectedOnlyByAuthentication(m) and
  not checksCurrentUser(m) and
  (
    m.hasExpressionBody()
    or
    exists(m.getBody().getAChildStmt())
  )
select m,
  "This action only requires an authenticated user and does not check that the current user owns, or is authorized to modify, the resource of the provided ID."
