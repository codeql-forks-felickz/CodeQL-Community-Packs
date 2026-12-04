/**
 * @name WCF service operation changes state over HTTP GET
 * @description A WCF web operation exposed over HTTP GET that changes state can be
 *              triggered by a cross-site request using the victim's credentials.
 * @kind problem
 * @problem.severity warning
 * @security-severity 8.8
 * @precision medium
 * @id githubsecuritylab/cs/wcf-state-change-over-get
 * @tags security
 *       external/cwe/cwe-352
 */

import csharp
import semmle.code.csharp.security.auth.ActionMethods

private predicate isOperationContract(Method method) {
  method
      .getAnAttribute()
      .getType()
      .hasFullyQualifiedName("System.ServiceModel", "OperationContractAttribute") and
  method
      .getDeclaringType()
      .getAnAttribute()
      .getType()
      .hasFullyQualifiedName("System.ServiceModel", "ServiceContractAttribute")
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

  Method getAContractMethod() {
    result = this and isOperationContract(this)
    or
    result = this.getAnUltimateImplementee() and isOperationContract(result)
  }
}

private predicate isGetAttribute(Attribute attr) {
  attr.getType().hasFullyQualifiedName("System.ServiceModel.Web", "WebGetAttribute")
  or
  attr.getType().hasFullyQualifiedName("System.ServiceModel.Web", "WebInvokeAttribute") and
  attr.getNamedArgument("Method").getValue().toUpperCase() = "GET"
}

private predicate isStateChangingOperation(WcfServiceOperation operation) {
  operation.isEdit()
  or
  operation
      .getName()
      .regexpReplaceAll("([a-z0-9])([A-Z])", "$1_$2")
      .toLowerCase()
      .regexpMatch("(.*_)?(update|delete|remove|edit|modify|change|set|save|cancel)(_.*)?")
  or
  operation
      .getName()
      .regexpMatch("(?i)(add|create|insert|place|submit|transfer|pay|purchase|approve|reset).*")
  or
  operation
      .getOverridee*()
      .getAnAttribute()
      .getType()
      .hasFullyQualifiedName(["Microsoft.AspNetCore.Mvc", "System.Web.Mvc", "System.Web.Http"],
        ["HttpPutAttribute", "HttpPatchAttribute", "HttpDeleteAttribute"])
}

from WcfServiceOperation operation, Attribute attr
where
  attr = [operation.getAContractMethod(), operation].getAnAttribute() and
  isGetAttribute(attr) and
  isStateChangingOperation(operation)
select operation,
  "This service operation may change state but is exposed over HTTP GET by $@, so it can be triggered by a cross-site request.",
  attr, "this attribute"
