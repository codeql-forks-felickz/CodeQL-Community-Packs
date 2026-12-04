/**
 * @name Insecure direct object reference protected only by authentication
 * @description A state-changing action that selects a resource by a user-supplied ID and is
 *              protected only by a plain `[Authorize]` attribute, without checking that the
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
import semmle.code.csharp.security.auth.ActionMethods
private import semmle.code.csharp.security.auth.MissingFunctionLevelAccessControlQuery as MissingAccessControl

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

private class WcfServiceOperation extends ActionMethod {
  WcfServiceOperation() {
    this.fromSource() and
    exists(this.getBody()) and
    (
      isOperationContract(this)
      or
      isOperationContract(this.getAnUltimateImplementee())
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
        .hasFullyQualifiedName("System.ServiceModel", ["ServiceSecurityContext", "OperationContext"])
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

private Attribute getAnApplicableAttribute(ActionMethod m) {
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

private predicate isAuthenticationOnlyAttribute(Attribute a) {
  isAuthorizeAttributeType(a.getType()) and
  not exists(a.getConstructorArgument(_)) and
  not exists(a.getNamedArgument(["Roles", "Users", "Policy"]))
}

private predicate isRestrictingAuthorizationAttribute(Attribute a) {
  not isAuthenticationOnlyAttribute(a) and
  not isAllowAnonymousAttributeType(a.getType()) and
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
  isAuthenticationOnlyAttribute(getAnApplicableAttribute(m)) and
  not isRestrictingAuthorizationAttribute(getAnApplicableAttribute(m)) and
  not isAllowAnonymousAttributeType(getAnApplicableAttribute(m).getType())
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
