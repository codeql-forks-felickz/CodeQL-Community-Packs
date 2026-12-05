/**
 * @name Missing access control on WCF service operation
 * @description A WCF service operation that modifies a resource selected by a caller-supplied
 *              ID without checking access may allow unauthorized modification of resources.
 * @kind problem
 * @problem.severity warning
 * @security-severity 8.1
 * @precision medium
 * @id githubsecuritylab/cs/missing-service-operation-access-control
 * @tags security
 *       external/cwe/cwe-285
 *       external/cwe/cwe-639
 *       external/cwe/cwe-862
 */

import csharp
import semmle.code.asp.WebConfig
import semmle.code.csharp.security.auth.ActionMethods
import semmle.code.csharp.security.auth.MissingFunctionLevelAccessControlQuery as MissingAccessControl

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

bindingset[name]
private string securityWords(string name) {
  result = splitWords(name.regexpReplaceAll("([A-Z]+)([A-Z][a-z])", "$1_$2"))
}

bindingset[name]
private predicate hasAuthorizationName(string name) {
  securityWords(name)
      .regexpMatch("(.*_)?(auth|authn|authz|authenticate|authenticated|authentication|authorize|authorized|authorization|authorise|authorised|authorisation)(_.*)?")
}

bindingset[name]
private predicate hasSecurityCheckName(string name) {
  hasAuthorizationName(name)
  or
  securityWords(name)
      .regexpMatch("(.*_)?(is|has|check|verify|validate|require|demand|can)(_.*)?_(role|roles|permission|permissions|principal)(_.*)?")
}

bindingset[name]
private predicate hasAuthorizationBehaviorName(string name) {
  hasAuthorizationName(name)
  or
  securityWords(name).regexpMatch("(.*_)?(permission|permissions|principal|role|roles)(_.*)?")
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
        .hasFullyQualifiedName("System.ServiceModel", "ServiceSecurityContext")
    or
    hasSecurityCheckName(this.(Call).getTarget().getName())
    or
    hasSecurityCheckName(this.(MemberAccess).getTarget().getName())
  }
}

private predicate isAuthorizationHelperCheck(WcfServiceOperation m, Expr e) {
  exists(ValueOrRefType t |
    (
      t = e.(Call).getTarget().getDeclaringType()
      or
      t = e.(MemberAccess).getTarget().getDeclaringType()
    ) and
    hasAuthorizationName(t.getName()) and
    not t.getUnboundDeclaration() = m.getDeclaringType().getABaseType*().getUnboundDeclaration()
  )
}

private predicate checksCurrentUser(WcfServiceOperation m) {
  exists(Expr check |
    (
      check instanceof CurrentUserCheck
      or
      isAuthorizationHelperCheck(m, check)
    ) and
    m.getAnAuthorizingCallable().calls*(check.getEnclosingCallable())
  )
}

private Class getAnUnboundBaseClass(ValueOrRefType t) {
  result = t.(Class).getBaseClass().getUnboundDeclaration()
}

private predicate hasAttributeUsage(Class c) {
  c.getAnAttribute().getType().hasFullyQualifiedName("System", "AttributeUsageAttribute")
}

private Class getAttributeUsageDeclaringClass(Class c) {
  result = c.getBaseClass*() and
  hasAttributeUsage(result) and
  not exists(Class closer |
    closer = c.getBaseClass*() and
    result = closer.getBaseClass+() and
    hasAttributeUsage(closer)
  )
}

private predicate isInheritableAttribute(Attribute a) {
  not a.getType()
      .hasFullyQualifiedName("System.Security.Permissions", "PrincipalPermissionAttribute") and
  not exists(Attribute usage |
    usage = getAttributeUsageDeclaringClass(a.getType()).getAnAttribute() and
    usage.getType().hasFullyQualifiedName("System", "AttributeUsageAttribute") and
    usage.getNamedArgument("Inherited").getValue() = "false"
  )
}

private Attribute getAnApplicableAttribute(WcfServiceOperation m) {
  result = m.getAnAttribute()
  or
  result = m.getDeclaringType().getAnAttribute()
  or
  exists(Method contract |
    contract = m.getAnUltimateImplementee() and
    isOperationContract(contract) and
    result = contract.getAnAttribute() and
    result
        .getType()
        .getABaseType*()
        .hasFullyQualifiedName("System.ServiceModel.Description", "IOperationBehavior")
  )
  or
  exists(Method overridden |
    overridden = m.getOverridee+() and
    overridden.getDeclaringType() instanceof Class and
    result = overridden.getAnAttribute() and
    isInheritableAttribute(result)
  )
  or
  exists(Class base |
    base = getAnUnboundBaseClass+(m.getDeclaringType()) and
    result = base.getAnAttribute() and
    isInheritableAttribute(result)
  )
}

private predicate isWcfAuthorizationAttribute(Attribute a) {
  a.getType().hasFullyQualifiedName("System.Security.Permissions", "PrincipalPermissionAttribute")
  or
  hasAuthorizationBehaviorName(a.getType().getABaseType*().getName()) and
  (
    a.getTarget() instanceof Method and
    a.getType()
        .getABaseType*()
        .hasFullyQualifiedName("System.ServiceModel.Description", "IOperationBehavior")
    or
    a.getTarget() instanceof Class and
    a.getType()
        .getABaseType*()
        .hasFullyQualifiedName("System.ServiceModel.Description", "IServiceBehavior")
  )
}

private XmlElement getAspNetCompatibilitySetting() {
  result.getFile() instanceof WebConfigXml and
  result.getName().toLowerCase() = "servicehostingenvironment" and
  result.getParent().getName().toLowerCase() = "system.servicemodel" and
  result.getParent().(XmlElement).getParent() instanceof ConfigurationXmlElement and
  result.getAnAttribute().getName().toLowerCase() = "aspnetcompatibilityenabled"
}

private string getXmlDirectory(XmlElement e) {
  result = e.getFile().getParentContainer().getRelativePath()
}

bindingset[path, directory]
private predicate pathIsWithinDirectory(string path, string directory) {
  directory = ["", "."]
  or
  exists(string rest | path = directory + "/" + rest)
}

private predicate hasAspNetCompatibleXmlAuth(WcfServiceOperation m) {
  MissingAccessControl::hasAuthViaXml(m) and
  exists(XmlElement setting, XmlAttribute enabled, string directory |
    setting = getAspNetCompatibilitySetting() and
    enabled = setting.getAnAttribute() and
    enabled.getName().toLowerCase() = "aspnetcompatibilityenabled" and
    enabled.getValue().toLowerCase() = "true" and
    directory = getXmlDirectory(setting) and
    pathIsWithinDirectory(m.getARoute(), directory) and
    not exists(XmlElement closer, string closerDirectory |
      closer = getAspNetCompatibilitySetting() and
      closerDirectory = getXmlDirectory(closer) and
      closerDirectory != directory and
      pathIsWithinDirectory(closerDirectory, directory) and
      pathIsWithinDirectory(m.getARoute(), closerDirectory)
    )
  )
}

from WcfServiceOperation m
where
  isStateChanging(m) and
  (
    isIdParameter(m.getAParameter())
    or
    exists(Method contract |
      contract = m.getAnUltimateImplementee() and
      isOperationContract(contract) and
      isIdParameter(contract.getAParameter())
    )
  ) and
  not checksCurrentUser(m) and
  not hasAspNetCompatibleXmlAuth(m) and
  not exists(Attribute a |
    a = getAnApplicableAttribute(m) and
    isWcfAuthorizationAttribute(a)
  ) and
  (m.hasExpressionBody() or exists(m.getStatementBody().getAChildStmt()))
select m,
  "This service operation modifies the resource of the provided ID without checking that the caller is authorized to do so."
