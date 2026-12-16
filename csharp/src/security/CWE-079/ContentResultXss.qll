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
    (
      value = "text/html" or
      value.matches("text/html;%") or
      value = "application/xhtml+xml" or
      value.matches("application/xhtml+xml;%")
    )
  )
}

/** An assignment to the property `name` of a `ContentResult`. */
private class ContentResultPropertyAssignment extends AssignExpr {
  string name;

  ContentResultPropertyAssignment() {
    exists(PropertyAccess pa | pa = this.getLeftOperand() |
      pa.getTarget().hasName(name) and
      pa.getTarget().getDeclaringType().getABaseType*() instanceof ContentResultClass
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

/** Holds if `e` flows to a return value in the same callable. */
private predicate returnedLocally(Expr e) {
  exists(Expr returned |
    e.getEnclosingCallable().canReturn(returned) and
    DataFlow::localExprFlow(e, returned)
  )
}

/**
 * The value assigned to `ContentResult.Content` where the same object has
 * `ContentType` set to an HTML content type.
 */
private class ContentPropertySink extends ContentResultXssSink {
  ContentPropertySink() {
    exists(ContentResultPropertyAssignment content, ContentResultPropertyAssignment contentType |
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
      returnedLocally(content.getTargetValue()) and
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
    exists(MethodCall mc, Method m |
      mc.getTarget() = m and
      m.hasName("Content") and
      m.getOverridee*()
          .getDeclaringType()
          .hasFullyQualifiedName("Microsoft.AspNetCore.Mvc", "ControllerBase") and
      m.getNumberOfParameters() >= 2 and
      isHtmlContentType(mc.getArgumentForParameter(m.getParameter(1))) and
      returnedLocally(mc) and
      this.getExpr() = mc.getArgumentForParameter(m.getParameter(0))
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
