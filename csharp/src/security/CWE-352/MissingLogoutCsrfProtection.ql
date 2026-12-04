/**
 * @name Logout action lacks CSRF protection
 * @description A logout action that signs out the current user without anti-forgery protection
 *              can be invoked cross-site, potentially disrupting the user's session.
 * @kind problem
 * @problem.severity warning
 * @security-severity 6.5
 * @precision medium
 * @id githubsecuritylab/cs/missing-logout-csrf-protection
 * @tags security
 *       external/cwe/cwe-352
 *       experimental
 */

/*
 * Copyright (c) 2025 GitHub, Inc.
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

import csharp
import semmle.code.csharp.frameworks.microsoft.AspNetCore
import semmle.code.csharp.security.auth.ActionMethods

private class LogoutAction extends ActionMethod {
  LogoutAction() {
    this = any(MicrosoftAspNetCoreMvcController controller).getAnActionMethod() and
    this.getName()
        .regexpReplaceAll("([a-z])([A-Z])", "$1_$2")
        .toLowerCase()
        .regexpMatch(".*(log_?out|sign_?out).*")
  }
}

private Class getAnUnboundBaseClass(Class controller) {
  result = controller.getBaseClass().getUnboundDeclaration()
}

private predicate isIgnoreAntiforgeryAttribute(Attribute attribute) {
  attribute
      .getType()
      .hasFullyQualifiedName("Microsoft.AspNetCore.Mvc", "IgnoreAntiforgeryTokenAttribute")
}

private predicate isAntiforgeryPolicyAttribute(Attribute attribute) {
  attribute instanceof ValidateAntiForgeryAttribute or
  isIgnoreAntiforgeryAttribute(attribute)
}

private Attribute getAnActionAntiforgeryAttribute(ActionMethod action) {
  exists(Method method |
    method = action.getOverridee*() and
    result = method.getAnAttribute() and
    isAntiforgeryPolicyAttribute(result) and
    not exists(Method closer, Attribute replacement |
      closer = action.getOverridee*() and
      closer.getOverridee+() = method and
      replacement = closer.getAnAttribute() and
      isAntiforgeryPolicyAttribute(replacement)
    )
  )
}

private Attribute getAControllerAntiforgeryAttribute(ActionMethod action) {
  exists(Class controller |
    controller = getAnUnboundBaseClass*(action.getDeclaringType()) and
    result = controller.getAnAttribute() and
    isAntiforgeryPolicyAttribute(result) and
    not exists(Class closer, Attribute replacement |
      closer = getAnUnboundBaseClass*(action.getDeclaringType()) and
      controller = getAnUnboundBaseClass+(closer) and
      replacement = closer.getAnAttribute() and
      isAntiforgeryPolicyAttribute(replacement)
    )
  )
}

private Attribute getAnEffectiveAntiforgeryAttribute(ActionMethod action) {
  result = getAnActionAntiforgeryAttribute(action)
  or
  not exists(getAnActionAntiforgeryAttribute(action)) and
  result = getAControllerAntiforgeryAttribute(action)
}

private predicate callsSignOut(ActionMethod action) {
  exists(Callable callable, MethodCall signOut |
    action.calls*(callable) and
    callable = signOut.getEnclosingCallable() and
    signOut.getTarget().getName() in ["SignOut", "SignOutAsync"] and
    (
      signOut
          .getTarget()
          .getDeclaringType()
          .getName()
          .regexpMatch(".*(Authentication|SignInManager).*")
      or
      signOut.getTarget().getName() = "SignOut" and
      signOut
          .getTarget()
          .getDeclaringType()
          .hasFullyQualifiedName("Microsoft.AspNetCore.Mvc", "ControllerBase") and
      callable = action and
      exists(Expr returned |
        action.canReturn(returned) and
        DataFlow::localExprFlow(signOut, returned)
      )
    )
  )
}

private predicate hasPostRestriction(ActionMethod action) {
  action
      .getOverridee*()
      .getAnAttribute()
      .getType()
      .getABaseType*()
      .hasFullyQualifiedName("Microsoft.AspNetCore.Mvc", "HttpPostAttribute") and
  not action
      .getOverridee*()
      .getAnAttribute()
      .getType()
      .getABaseType*()
      .hasFullyQualifiedName("Microsoft.AspNetCore.Mvc",
        [
          "HttpGetAttribute", "HttpHeadAttribute", "HttpOptionsAttribute", "HttpTraceAttribute",
          "AcceptVerbsAttribute"
        ])
}

private predicate hasManualAntiForgeryValidation(ActionMethod action) {
  exists(Callable callable, MethodCall validation |
    action.calls*(callable) and
    callable = validation.getEnclosingCallable() and
    validation.getTarget().getName() in ["Validate", "ValidateRequestAsync"] and
    validation
        .getTarget()
        .getDeclaringType()
        .getName()
        .regexpMatch(".*(AntiForgery|IAntiforgery).*")
  )
}

private predicate hasAntiForgeryAttribute(ActionMethod action) {
  not isIgnoreAntiforgeryAttribute(getAnEffectiveAntiforgeryAttribute(action)) and
  exists(Attribute attribute |
    attribute = getAnEffectiveAntiforgeryAttribute(action) and
    attribute instanceof ValidateAntiForgeryAttribute and
    (
      not attribute.getType().getName().matches("Auto%")
      or
      hasPostRestriction(action)
    )
  )
}

from LogoutAction action
where
  callsSignOut(action) and
  not hasManualAntiForgeryValidation(action) and
  not hasAntiForgeryAttribute(action)
select action, "This logout action lacks anti-forgery protection against cross-site requests."
