/**
 * @name Information exposure through an exception (extended)
 * @description Leaking information about an exception, such as messages and stack traces, or
 *              information about the server environment, to an external user can expose
 *              implementation details that are useful to an attacker for developing a
 *              subsequent exploit.
 * Known limitations:
 * - Locally caught throws are excluded lexically; interprocedural exception escape is not modeled.
 * - customErrors resolution uses the nearest ancestor Web.config with a root-level customErrors
 *   element. Location elements, machine-level defaults and configuration transforms are ignored.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 5.4
 * @precision medium
 * @id githubsecuritylab/cs/information-exposure-through-exception-extended
 * @tags security
 *       external/cwe/cwe-209
 *       external/cwe/cwe-497
 */

import csharp
import semmle.code.csharp.frameworks.System
import semmle.code.csharp.frameworks.system.web.Http
import semmle.code.csharp.frameworks.system.web.Mvc
import semmle.code.csharp.frameworks.system.web.Services
import semmle.code.csharp.frameworks.microsoft.AspNetCore
import semmle.code.csharp.security.dataflow.flowsinks.Remote
import semmle.code.asp.WebConfig
import ExceptionInformationExposure::PathGraph

/** An expression that is, or is a property of, a `System.Exception`. */
class ExceptionInformationSource extends DataFlow::ExprNode {
  ExceptionInformationSource() {
    exists(Expr expr |
      this.asExpr() = expr
      or
      this.asExpr().(PropertyAccess).getQualifier() = expr
    |
      expr.getType().(RefType).getABaseType*() instanceof SystemExceptionClass and
      not exists(Callable enclosingCallable | enclosingCallable = expr.getEnclosingCallable() |
        enclosingCallable.getDeclaringType().getABaseType*() instanceof SystemExceptionClass
      )
    )
  }
}

/** An access to a `System.Environment` property that describes the server environment. */
class SystemInformationSource extends DataFlow::ExprNode {
  SystemInformationSource() {
    exists(Property p |
      this.asExpr() = p.getAnAccess() and
      p.getDeclaringType().hasFullyQualifiedName("System", "Environment") and
      p.hasName([
          "CurrentDirectory", "MachineName", "OSVersion", "SystemDirectory", "UserDomainName",
          "UserName"
        ])
    )
  }
}

/** A value returned to the remote caller of an ASMX `[WebMethod]`. */
class WebMethodReturnSink extends DataFlow::ExprNode {
  WebMethodReturnSink() {
    exists(Method m |
      m.getAnAttribute().getType() instanceof SystemWebServicesWebMethodAttributeClass and
      m.canReturn(this.asExpr())
    )
  }
}

/** A value returned from an ASP.NET MVC, Web API or ASP.NET Core controller action method. */
class ActionMethodReturnSink extends DataFlow::ExprNode {
  ActionMethodReturnSink() {
    exists(Method m |
      m = any(MicrosoftAspNetCoreMvcController c).getAnActionMethod() or
      m = any(Controller c).getAnActionMethod() or
      m = any(ApiController c).getAnActionMethod()
    |
      m.canReturn(this.asExpr())
    )
  }
}

/** A value written to the response by a Razor view. */
class RazorWriteSink extends DataFlow::ExprNode {
  RazorWriteSink() {
    exists(MethodCall mc |
      mc.getTarget().hasName("Write") and
      mc.getTarget()
          .getUnboundDeclaration()
          .getDeclaringType()
          .hasFullyQualifiedName(["Microsoft.AspNetCore.Mvc.Razor", "System.Web.WebPages"],
            ["RazorPageBase", "WebPageExecutingBase"]) and
      this.asExpr() = mc.getArgument(0)
    )
  }
}

/** Holds if `c` passes a response body value in parameter `p`. */
predicate isControllerResponseArgument(Call c, Parameter p) {
  (
    c.getTarget().getUnboundDeclaration().getDeclaringType() instanceof
      MicrosoftAspNetCoreMvcControllerBaseClass and
    c.getTarget()
        .hasName([
            "Ok", "Json", "Content", "StatusCode", "BadRequest", "NotFound", "Conflict",
            "UnprocessableEntity", "Problem", "ValidationProblem"
          ])
    or
    c instanceof ObjectCreation and
    c.getTarget()
        .getDeclaringType()
        .getABaseType*()
        .hasFullyQualifiedName("Microsoft.AspNetCore.Mvc", ["ObjectResult", "JsonResult"])
  ) and
  p = c.getTarget().getAParameter() and
  p.getName() = ["value", "error", "data", "content", "detail", "title"]
}

/** A type whose methods handle ASP.NET (System.Web) requests. */
class SystemWebRequestHandlerType extends RefType {
  SystemWebRequestHandlerType() {
    this.getABaseType*().hasFullyQualifiedName("System.Web.UI", "Control") or
    this.getABaseType*().hasFullyQualifiedName("System.Web", ["IHttpHandler", "HttpApplication"])
  }
}

/**
 * The message of an exception thrown by an ASP.NET (System.Web) request handler, when the
 * application disables custom errors. The unhandled exception, including its message, is then
 * rendered to the remote client.
 */
class UnhandledExceptionMessageSink extends DataFlow::ExprNode {
  UnhandledExceptionMessageSink() {
    exists(ThrowElement t, ObjectCreation oc |
      DataFlow::localExprFlow(oc, t.getExpr()) and
      oc.getType().(RefType).getABaseType*() instanceof SystemExceptionClass and
      this.asExpr() = oc.getAnArgument() and
      t.getEnclosingCallable().getDeclaringType() instanceof SystemWebRequestHandlerType and
      not isLocallyHandledThrow(t, oc) and
      customErrorsAreOffForHandler(t)
    )
  }
}

/** Holds if `t` is definitely caught by a local try statement without a possible rethrow. */
predicate isLocallyHandledThrow(ThrowElement t, ObjectCreation oc) {
  exists(TryStmt ts, CatchClause handler, int handlerIndex |
    t.getParent*() = ts.getBlock() and
    handler = ts.getCatchClause(handlerIndex) and
    ts.definitelyHandles(oc.getType().(ExceptionClass), handler) and
    not exists(CatchClause earlier, int index, ThrowElement rethrow |
      earlier = ts.getCatchClause(index) and
      index <= handlerIndex and
      (
        earlier instanceof GeneralCatchClause or
        earlier.getCaughtExceptionType() = oc.getType().(ExceptionClass).getBaseClass*()
      ) and
      rethrow.getParent*() = earlier
    )
  )
}

/**
 * Holds if `source` is in or below the directory containing `config`.
 * Separate extractors can represent the same folder with different identities.
 */
private predicate isInConfigDirectory(File source, File config) {
  source.getParentContainer*().getAbsolutePath() = config.getParentContainer().getAbsolutePath()
}

/** Holds if the nearest root-level customErrors setting for `t` disables custom errors. */
predicate customErrorsAreOffForHandler(ThrowElement t) {
  exists(CustomErrorsXmlElement ce, SystemWebXmlElement sw |
    ce.getFile() instanceof WebConfigXml and
    ce.getParent() = sw and
    sw.getParent() instanceof ConfigurationXmlElement and
    ce.getAttributeValue("mode").toLowerCase() = "off" and
    isInConfigDirectory(t.getFile(), ce.getFile()) and
    not exists(CustomErrorsXmlElement closer, SystemWebXmlElement closerSw |
      closer.getFile() instanceof WebConfigXml and
      closer.getParent() = closerSw and
      closerSw.getParent() instanceof ConfigurationXmlElement and
      isInConfigDirectory(t.getFile(), closer.getFile()) and
      closer.getFile().getParentContainer().getParentContainer+().getAbsolutePath() =
        ce.getFile().getParentContainer().getAbsolutePath()
    )
  )
}

/**
 * A taint-tracking configuration for reasoning about exception and system information that flows
 * to remote user output.
 */
module ExceptionInformationExposureConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) {
    source instanceof ExceptionInformationSource or
    source instanceof SystemInformationSource
  }

  predicate isAdditionalFlowStep(DataFlow::Node source, DataFlow::Node sink) {
    sink.asExpr() =
      any(MethodCall mc |
        source.asExpr() = mc.getQualifier() and
        mc.getTarget().hasName("ToString") and
        mc.getQualifier().getType().(RefType).getABaseType*() instanceof SystemExceptionClass
      )
    or
    exists(ObjectCreation oc |
      oc.getObjectType().getNamespace().getFullName() =
        ["Newtonsoft.Json.Linq", "System.Text.Json.Nodes"] and
      source.asExpr() = oc.getAnArgument() and
      sink.asExpr() = oc
    )
    or
    exists(OperatorCall conversion |
      conversion.getTarget() instanceof ImplicitConversionOperator and
      conversion
          .getTarget()
          .getDeclaringType()
          .hasFullyQualifiedName("System.Text.Json.Nodes", "JsonNode") and
      source.asExpr() = conversion.getArgument(0) and
      sink.asExpr() = conversion
    )
    or
    exists(MethodCall create |
      create
          .getTarget()
          .getDeclaringType()
          .hasFullyQualifiedName("System.Text.Json.Nodes", "JsonValue") and
      create.getTarget().getUnboundDeclaration().hasName(["Create", "Create`1"]) and
      source.asExpr() = create.getArgument(0) and
      sink.asExpr() = create
    )
    or
    // The response body is exposed only if the resulting value is returned or written.
    exists(Call c, Parameter p |
      isControllerResponseArgument(c, p) and
      source.asExpr() = c.getArgumentForParameter(p) and
      sink.asExpr() = c
    )
  }

  predicate isSink(DataFlow::Node sink) {
    sink instanceof RemoteFlowSink or
    sink instanceof WebMethodReturnSink or
    sink instanceof ActionMethodReturnSink or
    sink instanceof RazorWriteSink or
    sink instanceof UnhandledExceptionMessageSink
  }

  predicate allowImplicitRead(DataFlow::Node node, DataFlow::ContentSet c) {
    (
      isSink(node)
      or
      exists(Expr e | e = node.asExpr() |
        exists(Call call, Parameter p |
          isControllerResponseArgument(call, p) and
          e = call.getArgumentForParameter(p)
        )
      )
    ) and
    (
      c.isField(_) or
      c.isProperty(_)
    )
  }

  predicate isBarrierIn(DataFlow::Node sanitizer) {
    // Avoid duplicate paths through nested exception values.
    sanitizer.asExpr().getType().(RefType).getABaseType*() instanceof SystemExceptionClass
  }

  predicate observeDiffInformedIncrementalMode() { any() }
}

module ExceptionInformationExposure = TaintTracking::Global<ExceptionInformationExposureConfig>;

from
  ExceptionInformationExposure::PathNode source, ExceptionInformationExposure::PathNode sink,
  string kind
where
  ExceptionInformationExposure::flowPath(source, sink) and
  (
    source.getNode() instanceof ExceptionInformationSource and
    kind = "exception information" and
    not sink.getNode() instanceof UnhandledExceptionMessageSink
    or
    source.getNode() instanceof SystemInformationSource and
    kind = "system information"
  )
select sink.getNode(), source, sink, "This information exposed to the user depends on $@.",
  source.getNode(), kind
