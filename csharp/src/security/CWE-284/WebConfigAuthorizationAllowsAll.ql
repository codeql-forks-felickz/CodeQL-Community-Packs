/**
 * @name Web.config authorization allows all users
 * @description An application that configures Forms or Windows authentication, but whose
 *              root `<authorization>` rules allow anonymous users without denying them first,
 *              may leave resources reachable without authentication.
 * @kind problem
 * @problem.severity warning
 * @security-severity 7.5
 * @precision medium
 * @id githubsecuritylab/cs/web-config-authorization-allows-all
 * @tags security
 *       experimental
 *       external/cwe/cwe-284
 *       external/cwe/cwe-862
 */

import csharp
import semmle.code.asp.WebConfig

/** Gets the lower-case `users` attribute value of the authorization rule `rule`, split by comma. */
private string getAUser(XmlElement rule) {
  result = rule.getAttributeValue("users").splitAt(",").trim().toLowerCase()
}

/** Holds if `rule` is an `<allow>` or `<deny>` element (selected by `kind`) that applies to all or anonymous users. */
private predicate isAllOrAnonymousRule(XmlElement rule, string kind) {
  rule.getName().toLowerCase() = kind and
  getAUser(rule) = ["*", "?"]
}

/**
 * Gets a lower-case HTTP verb value of an authorization rule, split by comma.
 * Empty entries are ignored and `*` is treated as a literal verb, as ASP.NET does.
 */
private string getAVerb(XmlElement rule) {
  result = rule.getAttributeValue("verbs").splitAt(",").trim().toLowerCase() and
  result != ""
}

/** Holds if `rule` is restricted to a specific set of HTTP verbs. */
private predicate restrictsVerbs(XmlElement rule) { exists(getAVerb(rule)) }

/** Holds if the preceding deny rules cover every HTTP verb matched by `allow`. */
private predicate precedingDeniesCoverAllow(XmlElement allow) {
  exists(XmlElement deny |
    deny = allow.getParent().getAChild() and
    deny.getIndex() < allow.getIndex() and
    isAllOrAnonymousRule(deny, "deny") and
    not restrictsVerbs(deny)
  )
  or
  restrictsVerbs(allow) and
  forall(string verb | verb = getAVerb(allow) |
    exists(XmlElement deny |
      deny = allow.getParent().getAChild() and
      deny.getIndex() < allow.getIndex() and
      isAllOrAnonymousRule(deny, "deny") and
      getAVerb(deny) = verb
    )
  )
}
/** An application-wide `<authorization>` element, that is, one that is not inside a `<location>`. */
class RootAuthorizationXmlElement extends XmlElement {
  RootAuthorizationXmlElement() {
    this.getName().toLowerCase() = "authorization" and
    this.getParent().(SystemWebXmlElement).getParent() instanceof ConfigurationXmlElement and
    this.getFile() instanceof WebConfigXml
  }
}

/** Holds if `f` configures Forms or Windows authentication. */
predicate configuresAuthentication(WebConfigXml f) {
  exists(XmlElement auth |
    auth.getFile() = f and
    auth.getName().toLowerCase() = "authentication" and
    auth.getParent().(SystemWebXmlElement).getParent() instanceof ConfigurationXmlElement and
    auth.getAttributeValue("mode").toLowerCase() = ["forms", "windows"]
  )
}

from RootAuthorizationXmlElement authz, XmlElement allow
where
  allow = authz.getAChild() and
  isAllOrAnonymousRule(allow, "allow") and
  not precedingDeniesCoverAllow(allow) and
  configuresAuthentication(authz.getFile())
select allow,
  "This authorization rule allows anonymous users, although the configuration enables authentication."
