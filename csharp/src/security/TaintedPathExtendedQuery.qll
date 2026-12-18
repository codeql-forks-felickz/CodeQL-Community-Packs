/**
 * Provides a taint-tracking configuration for reasoning about uncontrolled data in path
 * expressions. It reuses the sources, sinks and sanitizers of `cs/path-injection`, but does
 * not treat null checks, character checks or length checks as validating a whole path.
 * It tracks copies made character by character, and recognizes the currently modeled
 * `StreamReader` and `System.Web.HttpResponse` path sinks.
 */

import csharp
private import semmle.code.csharp.controlflow.Guards
private import semmle.code.csharp.frameworks.system.IO
private import semmle.code.csharp.security.Sanitizers
private import semmle.code.csharp.security.dataflow.TaintedPathQuery as TP

/**
 * Holds if `g` guards a data flow node with boolean value, where `sub` is the
 * sub-expression of `g` that is structurally equal to the guarded expression.
 */
private predicate booleanGuardFor(Guard g, Expr sub) {
  exists(GuardedDataFlowNode n, GuardValue v |
    g = n.getAGuard(sub, v) and
    exists(v.asBooleanValue())
  )
}

/** Gets `g`, or an operand (transitively) of `g` when it is a logical operation. */
private Expr getALogicalOperand(Guard g) {
  result = g
  or
  result = getALogicalOperand(g).(LogicalOperation).getAnOperand()
}

/**
 * Holds if the check `op` on `sub` (a sub-expression of `op`) is insufficient to prevent path
 * tampering of `sub`.
 */
bindingset[op, sub]
pragma[inline_late]
private predicate isWeakCheck(Expr op, Expr sub) {
  // The weak guards from `cs/path-injection`.
  exists(Method m | op.(MethodCall).getTarget() = m |
    m.getName() = ["StartsWith", "EndsWith", "IsNullOrEmpty", "IsNullOrWhiteSpace"] or
    m = any(SystemIOFileClass f).getAMethod("Exists") or
    m = any(SystemIODirectoryClass f).getAMethod("Exists")
  )
  or
  op.(Guard).controlsNode(_, _, any(GuardValue nv | nv.isNullness(_)))
  or
  // `sub == null`, `sub != null`, `sub is null` and `sub is not null` only check for nullness.
  op.(EqualityOperation).getAnOperand() = sub and
  op.(EqualityOperation).getAnOperand() instanceof NullLiteral
  or
  op.(IsExpr).getExpr() = sub and
  (
    op.(IsExpr).getPattern() instanceof NullLiteral or
    op.(IsExpr).getPattern().(NotPatternExpr).getPattern() instanceof NullLiteral
  )
  or
  // Comparing a character with the NUL character (e.g. `path[i] != 0` in a copy loop) does
  // not validate it.
  exists(Expr other |
    op.(EqualityOperation).getAnOperand().stripImplicit() = sub and
    other = op.(EqualityOperation).getAnOperand().stripImplicit() and
    other != sub and
    sub.getType() instanceof CharType
  |
    other.(IntegerLiteral).getValue() = "0" or
    other.(CharLiteral).getValue().codePointAt(0) = 0
  )
  or
  // Inspecting a single character, or the length, of a path does not validate the path. The
  // same holds for counting the items of an object the path is read from, such as
  // `Request.Form.Files.Count`.
  sub = any(ElementAccess ea).getQualifier()
  or
  sub = qualifierChain(any(PropertyAccess pa | pa.getTarget().hasName(["Length", "Count"])))
}

/** Gets a qualifier of `e`, or (recursively) a qualifier of such a qualifier. */
private Expr qualifierChain(QualifiableExpr e) {
  result = e.getQualifier()
  or
  result = qualifierChain(e.getQualifier())
}

/**
 * Holds if guard `g`, with `sub` being the sub-expression of `g` that is structurally equal to
 * the guarded expression, is insufficient to prevent path tampering of that expression.
 */
private predicate isWeakGuardFor(Guard g, Expr sub) {
  booleanGuardFor(g, sub) and
  exists(Expr op |
    op = getALogicalOperand(g) and
    sub.getParent*() = op and
    isWeakCheck(op, sub)
  )
}

/** Holds when the checked character must equal a safe ASCII filename character. */
private predicate isSafeCharacterEquality(Guard g, Expr sub, GuardValue v) {
  (
    g instanceof EQExpr and v.asBooleanValue() = true
    or
    g instanceof NEExpr and v.asBooleanValue() = false
  ) and
  exists(EqualityOperation comparison, CharLiteral allowed |
    comparison = g and
    comparison.getAnOperand().stripImplicit() = sub.stripImplicit() and
    allowed = comparison.getAnOperand().stripImplicit() and
    allowed.getValue().regexpMatch("[A-Za-z0-9_-]")
  )
}

/** A conditional that validates a path or constrains a character to a safe value. */
class StrongPathCheck extends DataFlow::ExprNode {
  StrongPathCheck() {
    exists(Guard g, Expr sub, GuardValue v |
      g = this.(GuardedDataFlowNode).getAGuard(sub, v) and
      exists(v.asBooleanValue()) and
      (
        not this.getType() instanceof CharType and not isWeakGuardFor(g, sub)
        or
        this.getType() instanceof CharType and isSafeCharacterEquality(g, sub, v)
      )
    )
  }
}

/**
 * Holds if `constructor` is one of the `StreamReader` overloads modeled as a path sink.
 */
private predicate isModeledStreamReaderConstructor(Constructor constructor) {
  constructor.getDeclaringType().hasFullyQualifiedName("System.IO", "StreamReader") and
  (
    constructor.getNumberOfParameters() = 1 and
    constructor.getParameter(0).getType() instanceof StringType
    or
    constructor.getNumberOfParameters() = 2 and
    constructor.getParameter(0).getType() instanceof StringType and
    constructor.getParameter(1).getType().hasFullyQualifiedName("System", "Boolean")
    or
    constructor.getNumberOfParameters() = 2 and
    constructor.getParameter(0).getType() instanceof StringType and
    constructor.getParameter(1).getType().hasFullyQualifiedName("System.IO", "FileStreamOptions")
    or
    constructor.getNumberOfParameters() = 2 and
    constructor.getParameter(0).getType() instanceof StringType and
    constructor.getParameter(1).getType().hasFullyQualifiedName("System.Text", "Encoding")
    or
    constructor.getNumberOfParameters() = 3 and
    constructor.getParameter(0).getType() instanceof StringType and
    constructor.getParameter(1).getType().hasFullyQualifiedName("System.Text", "Encoding") and
    constructor.getParameter(2).getType().hasFullyQualifiedName("System", "Boolean")
    or
    constructor.getNumberOfParameters() = 4 and
    constructor.getParameter(0).getType() instanceof StringType and
    constructor.getParameter(1).getType().hasFullyQualifiedName("System.Text", "Encoding") and
    constructor.getParameter(2).getType().hasFullyQualifiedName("System", "Boolean") and
    constructor.getParameter(3).getType().hasFullyQualifiedName("System", "Int32")
    or
    constructor.getNumberOfParameters() = 4 and
    constructor.getParameter(0).getType() instanceof StringType and
    constructor.getParameter(1).getType().hasFullyQualifiedName("System.Text", "Encoding") and
    constructor.getParameter(2).getType().hasFullyQualifiedName("System", "Boolean") and
    constructor.getParameter(3).getType().hasFullyQualifiedName("System.IO", "FileStreamOptions")
  )
}

/**
 * Holds if `target` is a `System.Web` response file-writing method from the manual models.
 */
private predicate isModeledResponseFileMethod(Method target) {
  target.getName() = "TransmitFile" and
  (
    target.getNumberOfParameters() = 1 and
    target.getParameter(0).getType() instanceof StringType
    or
    target.getNumberOfParameters() = 3 and
    target.getParameter(0).getType() instanceof StringType and
    target.getParameter(1).getType().hasFullyQualifiedName("System", "Int64") and
    target.getParameter(2).getType().hasFullyQualifiedName("System", "Int64")
  )
  or
  target.getName() = "WriteFile" and
  (
    target.getNumberOfParameters() = 1 and
    target.getParameter(0).getType() instanceof StringType
    or
    target.getNumberOfParameters() = 2 and
    target.getParameter(0).getType() instanceof StringType and
    target.getParameter(1).getType().hasFullyQualifiedName("System", "Boolean")
    or
    target.getNumberOfParameters() = 3 and
    target.getParameter(0).getType() instanceof StringType and
    target.getParameter(1).getType().hasFullyQualifiedName("System", "Int64") and
    target.getParameter(2).getType().hasFullyQualifiedName("System", "Int64")
  )
}

/**
 * A path sink from the current manual models. The public C# API does not expose the kind
 * associated with an arbitrary models-as-data sink, so keep this list aligned with the
 * path-injection rows in the extension pack instead of treating every modeled sink as a path.
 */
private class ModeledPathSink extends DataFlow::ExprNode {
  ModeledPathSink() {
    exists(Call call, Constructor target |
      call.getTarget() = target and
      isModeledStreamReaderConstructor(target) and
      this.asExpr() = call.getArgumentForParameter(target.getParameter(0))
    )
    or
    exists(MethodCall call, Method target, Method frameworkMethod |
      target = call.getTarget() and
      frameworkMethod = target.getOverridee*() and
      isModeledResponseFileMethod(frameworkMethod) and
      frameworkMethod
          .getDeclaringType()
          .hasFullyQualifiedName("System.Web", ["HttpResponse", "HttpResponseBase"]) and
      this.asExpr() = call.getArgumentForParameter(target.getParameter(0))
    )
  }
}

/** A data flow sink for uncontrolled data in path expressions. */
class Sink extends DataFlow::Node {
  Sink() { this instanceof TP::Sink or this instanceof ModeledPathSink }
}

/** A sanitizer for uncontrolled data in path expressions. */
class Sanitizer extends DataFlow::Node {
  Sanitizer() {
    this instanceof TP::Sanitizer and
    not this instanceof TP::PathCheck and
    not this.getType() instanceof CharType
    or
    this instanceof TP::RequestMapPathSanitizer
    or
    // Characters are not sanitized, as a path can be rebuilt character by character.
    this instanceof SimpleTypeSanitizedExpr and
    not this.getType() instanceof CharType
    or
    this instanceof GuidSanitizedExpr
    or
    this instanceof StrongPathCheck
  }
}

private module TaintedPathExtendedConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) { source instanceof TP::Source }

  predicate isSink(DataFlow::Node sink) { sink instanceof Sink }

  predicate isBarrier(DataFlow::Node node) { node instanceof Sanitizer }

  predicate isAdditionalFlowStep(DataFlow::Node pred, DataFlow::Node succ) {
    exists(IndexerRead read |
      read.getIndexer().getDeclaringType() instanceof StringType and
      pred.asExpr() = read.getQualifier() and
      succ.asExpr() = read and
      not TaintTracking::localTaintStep(pred, succ)
    )
  }

  predicate observeDiffInformedIncrementalMode() { any() }
}

/** A taint-tracking module for uncontrolled data in path expressions. */
module TaintedPathExtended = TaintTracking::Global<TaintedPathExtendedConfig>;
