/**
 * @name State-changing action reachable without authentication
 * @description An MVC or Web API action that changes server state (for example by handling a
 *              `POST`, `PUT`, `PATCH` or `DELETE` request) and is not protected by any
 *              authorization attribute, global authorization policy or check of the current
 *              user can be invoked by anonymous remote clients. This also covers actions where
 *              `[AllowAnonymous]` overrides a controller-level `[Authorize]`.
 * @kind problem
 * @problem.severity warning
 * @security-severity 7.5
 * @precision medium
 * @id githubsecuritylab/cs/missing-authentication-state-changing-action
 * @tags security
 *       experimental
 *       external/cwe/cwe-284
 *       external/cwe/cwe-306
 *       external/cwe/cwe-862
 */

import csharp
import semmle.code.csharp.frameworks.microsoft.AspNetCore
import semmle.code.csharp.frameworks.system.web.Http as SystemWebHttp
import semmle.code.csharp.frameworks.system.web.Mvc as SystemWebMvc
import AccessControl.AccessControlCoverage
private import semmle.code.csharp.security.auth.MissingFunctionLevelAccessControlQuery as MissingAccessControl

/** Holds if `m` has an `[AllowAnonymous]` attribute, on itself, its controller or a base class. */
predicate isAllowedAnonymously(ActionMethod m) {
  isAllowAnonymousAttribute(m, getAnApplicableAttribute(m))
}

/**
 * Holds if an authorization requirement applies to `m`: an authorization attribute, or a global
 * policy. `[AllowAnonymous]` bypasses such a requirement.
 */
predicate hasAuthorizationRequirement(ActionMethod m) {
  isAuthorizationAttribute(m, getAnApplicableAttribute(m)) or hasGlobalAuthorizationPolicy(m)
}

private class ClassicMvcActionMethod extends ActionMethod {
  ClassicMvcActionMethod() { this = any(SystemWebMvc::Controller c).getAnActionMethod() }
}

private class ClassicWebApiActionMethod extends ActionMethod {
  ClassicWebApiActionMethod() { this = any(SystemWebHttp::ApiController c).getAnActionMethod() }
}

from ActionMethod m, string msg
where
  (
    m = any(MicrosoftAspNetCoreMvcController c).getAnActionMethod()
    or
    m instanceof ClassicMvcActionMethod
    or
    m instanceof ClassicWebApiActionMethod
  ) and
  (
    hasMutatingHttpVerb(m)
    or
    isStateChanging(m) and not isReadOnlyViewAction(m)
  ) and
  not (hasHttpGet(m) and not hasMutatingHttpVerb(m)) and
  not isAuthenticationFlow(m) and
  not checksCurrentUser(m) and
  m.hasNonEmptyBody() and
  // A `Web.config` rule that denies anonymous users also applies to `[AllowAnonymous]` actions.
  not MissingAccessControl::hasAuthViaXml(m) and
  (
    (not hasAuthorizationRequirement(m) or hasAnonymousControllerMapping(m)) and
    msg = "This state-changing action can be invoked without authentication."
    or
    // `[AllowAnonymous]` overrides the authorization of an action that acts on an existing
    // resource selected by ID.
    isAllowedAnonymously(m) and
    hasAuthorizationRequirement(m) and
    not hasAnonymousControllerMapping(m) and
    hasIdParameter(m) and
    msg =
      "This state-changing action is marked [AllowAnonymous], which overrides the authorization that otherwise applies to it."
  )
select m, msg
