/**
 * Provides a taint-tracking configuration for reasoning about cross-site
 * scripting (XSS) through ASP.NET Core `ContentResult` responses that are
 * served with an HTML content type.
 */

import csharp
private import semmle.code.csharp.security.dataflow.XSSQuery as Xss
private import semmle.code.csharp.security.dataflow.flowsources.FlowSources

/** The class `Microsoft.AspNetCore.Mvc.ContentResult`. */
class ContentResultClass extends Class {
  ContentResultClass() { this.hasFullyQualifiedName("Microsoft.AspNetCore.Mvc", "ContentResult") }
}

/**
 * Holds if `e` is a constant content type that browsers render as HTML
 * (for example `text/html` or `application/xhtml+xml`).
 */
bindingset[e]
predicate isHtmlContentType(Expr e) {
  exists(string value |
    value = e.getValue().toLowerCase() and
    value.regexpMatch("(text/html|application/xhtml\\+xml)[ \\t]*(;.*)?")
  )
}

/** An assignment to the property `name` of a `ContentResult`. */
private class ContentResultPropertyAssignment extends AssignExpr {
  string name;

  ContentResultPropertyAssignment() {
    exists(PropertyAccess pa | pa = this.getLeftOperand() |
      pa.getTarget().hasName(name) and
      pa.getTarget().getDeclaringType() instanceof ContentResultClass
    )
  }

  /** Gets the name of the assigned property. */
  string getPropertyName() { result = name }

  /** Gets an expression identifying the value of the `ContentResult` object. */
  Expr getTargetValue() {
    result = this.getParent().(ObjectInitializer).getParent().(ObjectCreation)
    or
    not this.getParent() instanceof ObjectInitializer and
    result = this.getLeftOperand().(PropertyAccess).getQualifier()
  }
}

/** A data flow sink for `ContentResult` XSS vulnerabilities. */
abstract class ContentResultXssSink extends DataFlow::ExprNode { }

/** A framework `Content` call with a constant HTML content type. */
private class HtmlContentCall extends MethodCall {
  HtmlContentCall() {
    exists(Method m |
      this.getTarget() = m and
      m.hasName("Content") and
      m.getDeclaringType().hasFullyQualifiedName("Microsoft.AspNetCore.Mvc", "ControllerBase") and
      m.getNumberOfParameters() >= 2 and
      isHtmlContentType(this.getArgumentForParameter(m.getParameter(1)))
    )
  }
}

/**
 * Holds when a value is replaced with a known safe value immediately before
 * returning the same local result.
 */
private predicate safelyOverwritten(Expr origin, Expr target, Expr returned, string name) {
  exists(ContentResultPropertyAssignment replacement, BlockStmt block, int i |
    replacement.getPropertyName() = name and
    block.getStmt(i).(ExprStmt).getExpr() = replacement and
    block.getStmt(i + 1).(ReturnStmt).getExpr() = returned and
    replacement.getTargetValue().(LocalVariableRead).getTarget() =
      returned.(LocalVariableRead).getTarget() and
    not returned.(LocalVariableRead).getTarget().isCaptured() and
    not exists(TryStmt t |
      t.getEnclosingCallable() = origin.getEnclosingCallable() and t.hasFinally()
    ) and
    not exists(UsingStmt u | u.getEnclosingCallable() = origin.getEnclosingCallable()) and
    DataFlow::localExprFlow(target, replacement.getTargetValue()) and
    origin.getControlFlowNode().strictlyDominates(replacement.getControlFlowNode()) and
    (
      name = "Content" and
      (
        exists(replacement.getRightOperand().getValue())
        or
        exists(MethodCall encoder |
          encoder = replacement.getRightOperand() and
          encoder.getNumberOfArguments() = 1 and
          encoder.getArgument(0) instanceof LocalScopeVariableRead and
          DataFlow::exprNode(encoder) instanceof Xss::Sanitizer
        )
      )
      or
      name = "ContentType" and
      replacement.getRightOperand().getValue().toLowerCase().regexpMatch("text/plain[ \\t]*(;.*)?")
    )
  )
}

/**
 * The value assigned to `ContentResult.Content` where the same object has
 * `ContentType` set to an HTML content type.
 */
private class ContentPropertySink extends ContentResultXssSink {
  ContentPropertySink() {
    exists(
      ContentResultPropertyAssignment content, ContentResultPropertyAssignment contentType,
      Expr returned
    |
      content.getPropertyName() = "Content" and
      contentType.getPropertyName() = "ContentType" and
      (
        content.getParent() = contentType.getParent() and
        content.getParent() instanceof ObjectInitializer
        or
        DataFlow::localExprFlow(content.getTargetValue(), contentType.getTargetValue())
        or
        DataFlow::localExprFlow(contentType.getTargetValue(), content.getTargetValue())
      ) and
      isHtmlContentType(contentType.getRightOperand()) and
      content.getEnclosingCallable().canReturn(returned) and
      DataFlow::localExprFlow(content.getTargetValue(), returned) and
      not safelyOverwritten(content, content.getTargetValue(), returned, "Content") and
      not safelyOverwritten(contentType, contentType.getTargetValue(), returned, "ContentType") and
      this.getExpr() = content.getRightOperand()
    )
  }
}

/**
 * The `content` argument of a `ControllerBase.Content(content, contentType, ...)`
 * call where `contentType` is an HTML content type.
 */
private class ControllerContentSink extends ContentResultXssSink {
  ControllerContentSink() {
    exists(HtmlContentCall mc, Expr returned |
      mc.getEnclosingCallable().canReturn(returned) and
      DataFlow::localExprFlow(mc, returned) and
      not safelyOverwritten(mc, mc, returned, "Content") and
      not safelyOverwritten(mc, mc, returned, "ContentType") and
      this.getExpr() = mc.getArgumentForParameter(mc.getTarget().getParameter(0))
    )
  }
}

/** A later `Content` assignment to a result created by `ControllerBase.Content`. */
private class ControllerContentPropertySink extends ContentResultXssSink {
  ControllerContentPropertySink() {
    exists(
      HtmlContentCall mc, ContentResultPropertyAssignment content, Expr returned, BlockStmt b, int i
    |
      (
        exists(mc.getArgumentForParameter(mc.getTarget().getParameter(0)).getValue())
        or
        DataFlow::exprNode(mc.getArgumentForParameter(mc.getTarget().getParameter(0))) instanceof
          Xss::Sanitizer
      ) and
      content.getPropertyName() = "Content" and
      b.getStmt(i).(ExprStmt).getExpr() = content and
      b.getStmt(i + 1).(ReturnStmt).getExpr() = returned and
      content.getTargetValue().(LocalVariableRead).getTarget() =
        returned.(LocalVariableRead).getTarget() and
      not returned.(LocalVariableRead).getTarget().isCaptured() and
      not exists(TryStmt t |
        t.getEnclosingCallable() = mc.getEnclosingCallable() and t.hasFinally()
      ) and
      not exists(UsingStmt u | u.getEnclosingCallable() = mc.getEnclosingCallable()) and
      DataFlow::localExprFlow(mc, content.getTargetValue()) and
      DataFlow::localExprFlow(content.getTargetValue(), returned) and
      mc.getEnclosingCallable().canReturn(returned) and
      mc.getControlFlowNode().strictlyDominates(content.getControlFlowNode()) and
      content.getControlFlowNode().strictlyDominates(returned.getControlFlowNode()) and
      not exists(ContentResultPropertyAssignment contentType |
        contentType.getPropertyName() = "ContentType" and
        DataFlow::localExprFlow(mc, contentType.getTargetValue()) and
        DataFlow::localExprFlow(contentType.getTargetValue(), returned) and
        contentType.reachableFrom(mc)
      ) and
      this.getExpr() = content.getRightOperand()
    )
  }
}

/** A taint-tracking configuration for `ContentResult` XSS vulnerabilities. */
module ContentResultXssConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) { source instanceof ActiveThreatModelSource }

  predicate isSink(DataFlow::Node sink) { sink instanceof ContentResultXssSink }

  predicate isBarrier(DataFlow::Node node) { node instanceof Xss::Sanitizer }

  predicate observeDiffInformedIncrementalMode() { any() }
}

/** Taint tracking for `ContentResult` XSS vulnerabilities. */
module ContentResultXssFlow = TaintTracking::Global<ContentResultXssConfig>;
