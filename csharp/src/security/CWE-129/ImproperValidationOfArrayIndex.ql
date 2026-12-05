/**
 * @name Improper validation of user-provided array index
 * @description Using an externally controlled integer as an array index without checking
 *              that it is within the bounds of the array can cause an
 *              `IndexOutOfRangeException` and a denial of service.
 * @kind path-problem
 * @problem.severity warning
 * @security-severity 5.3
 * @precision medium
 * @id githubsecuritylab/cs/improper-validation-of-array-index
 * @tags security
 *       external/cwe/cwe-129
 */

import csharp
import semmle.code.csharp.controlflow.Guards
import semmle.code.csharp.dataflow.SSA
import semmle.code.csharp.frameworks.System
import semmle.code.csharp.security.dataflow.flowsources.FlowSources
import ImproperArrayIndex::PathGraph

/**
 * Holds if the array index `index` is guarded by the relational comparison `guard`
 * evaluating to `branch`, where `operand` is the operand of `guard` that (after
 * stripping casts) is structurally equal to `index`.
 */
private predicate guardedIndex(Expr index, RelationalOperation guard, Expr operand, boolean branch) {
  exists(GuardValue v |
    guard.(Guard).controlsNode(index.stripImplicit().getControlFlowNode(), operand.stripCasts(), v) and
    v.asBooleanValue() = branch and
    operand = guard.getAnOperand()
  )
}

/**
 * Strips value-preserving integral casts, optionally allowing full-width
 * signed-to-unsigned casts for upper-bound checks.
 */
private Expr stripGuardCasts(Expr expr, boolean allowUnsigned) {
  not expr instanceof CastExpr and result = expr and allowUnsigned = [true, false]
  or
  exists(CastExpr cast, IntegralType sourceType, IntegralType targetType |
    expr = cast and
    sourceType = cast.getExpr().getType() and
    targetType = cast.getTargetType() and
    allowUnsigned = [true, false] and
    (
      sourceType = targetType
      or
      targetType.getSize() > sourceType.getSize() and
      (
        targetType instanceof SignedIntegralType
        or
        sourceType instanceof UnsignedIntegralType
      )
      or
      allowUnsigned = true and
      sourceType instanceof SignedIntegralType and
      targetType instanceof UnsignedIntegralType and
      targetType.getSize() >= sourceType.getSize()
    ) and
    result = stripGuardCasts(cast.getExpr(), allowUnsigned)
  )
}

/** Holds if `length` measures the indexed dimension of the same array. */
bindingset[dimension]
private predicate isArrayLength(Expr length, ArrayAccess array, int dimension) {
  zeroBasedArray(array.getQualifier()) and
  (
    exists(PropertyAccess access |
      stripGuardCasts(length, true) = access and
      access.getTarget() = any(SystemArrayClass c).getLengthProperty() and
      array.getQualifier().getType().(ArrayType).getRank() = 1 and
      sameArray(access.getQualifier(), array.getQualifier())
    )
    or
    dimensionBound(length, array, dimension, "GetLength")
  )
}

bindingset[dimension]
private predicate dimensionBound(Expr bound, ArrayAccess array, int dimension, string methodName) {
  methodName = ["GetLength", "GetLowerBound", "GetUpperBound"] and
  (methodName = "GetLength" or exists(stripGuardCasts(bound, false))) and
  exists(MethodCall call |
    stripGuardCasts(bound, true) = call and
    call.getTarget().getDeclaringType() instanceof SystemArrayClass and
    call.getTarget().hasName(methodName) and
    call.getArgument(0).getIntValue() = dimension and
    sameArray(call.getQualifier(), array.getQualifier())
  )
}

/** Rectangular arrays with unknown origins may have nonzero lower bounds. */
private predicate zeroBasedArray(Expr array) {
  array.getType().(ArrayType).getRank() = 1
  or
  array.stripCasts() instanceof ArrayCreation
  or
  exists(SsaDefinition definition |
    array.stripCasts() = definition.getARead() and
    forall(SsaDefinition origin | origin = definition.getAnUltimateDefinition() |
      origin.(SsaExplicitWrite).getValue().stripCasts() instanceof ArrayCreation
    )
  )
}

private predicate sameArray(Expr array1, Expr array2) {
  array1.stripCasts() = array2.stripCasts()
  or
  array1 instanceof ThisAccess and array2 instanceof ThisAccess
  or
  exists(SsaDefinition definition |
    array1.stripCasts() = definition.getARead() and
    array2.stripCasts() = definition.getARead() and
    (
      definition.getSourceVariable().getAssignable() instanceof LocalScopeVariable
      or
      definition.getSourceVariable().getAssignable() instanceof Field
    )
  )
}

private CastExpr getACast(Expr expr) {
  result = expr
  or
  result = getACast(expr.(CastExpr).getExpr())
}

/** Holds if `bound` excludes the array length, including `Length - 1`. */
bindingset[dimension, strict]
private predicate safeUpperBound(Expr bound, ArrayAccess access, int dimension, boolean strict) {
  dimensionBound(bound, access, dimension, "GetUpperBound") and strict = [true, false]
  or
  isArrayLength(bound, access, dimension) and strict = true
  or
  exists(SubExpr sub, int offset |
    stripGuardCasts(bound, false) = sub and
    sub.getType() instanceof SignedIntegralType and
    isArrayLength(sub.getLeftOperand(), access, dimension) and
    exists(stripGuardCasts(sub.getLeftOperand(), false)) and
    offset = sub.getRightOperand().getIntValue() and
    (
      offset > 0
      or
      offset = 0 and strict = true
    )
  )
}

/** Holds if this specific index is bounded from above by a dominating comparison. */
bindingset[dimension]
private predicate upperBoundChecked(ArrayAccess access, Expr index, int dimension) {
  exists(RelationalOperation guard, Expr operand, Expr bound, boolean branch |
    guardedIndex(index, guard, operand, branch) and
    exists(stripGuardCasts(operand, true))
  |
    (
      branch = true and operand = guard.getLesserOperand() and bound = guard.getGreaterOperand()
      or
      branch = false and operand = guard.getGreaterOperand() and bound = guard.getLesserOperand()
    ) and
    safeUpperBound(bound, access, dimension,
      any(boolean strict |
        strict = true and
        (
          branch = true and guard.isStrict()
          or
          branch = false and not guard.isStrict()
        )
        or
        strict = false and
        (
          branch = true and not guard.isStrict()
          or
          branch = false and guard.isStrict()
        )
      ))
  )
}

/**
 * Holds if a full-width unsigned conversion of the index makes a negative index
 * fail the upper-bound check, including comparisons with implicit promotions.
 */
private predicate unsignedCastUpperBound(
  RelationalOperation guard, Expr indexOperand, Expr boundOperand, boolean branch
) {
  exists(CastExpr indexCast |
    indexCast = getACast(indexOperand) and
    indexCast.getTargetType() instanceof UnsignedIntegralType and
    exists(stripGuardCasts(indexOperand, true)) and
    // Every unsigned conversion must send negatives above any Int32 array length.
    forall(CastExpr cast |
      cast = getACast(indexOperand) and cast.getTargetType() instanceof UnsignedIntegralType
    |
      cast.getTargetType().(IntegralType).getSize() >= any(IntType intType).getSize()
    ) and
    exists(stripGuardCasts(boundOperand, true)) and
    (
      branch = true and
      guard.isStrict() and
      indexOperand = guard.getLesserOperand() and
      boundOperand = guard.getGreaterOperand()
      or
      branch = false and
      not guard.isStrict() and
      indexOperand = guard.getGreaterOperand() and
      boundOperand = guard.getLesserOperand()
    )
  )
}

/**
 * Holds if `index` is bounded from below by its array dimension's lower bound.
 */
bindingset[access, index, dimension]
private predicate lowerBoundChecked(ArrayAccess access, Expr index, int dimension) {
  zeroBasedArray(access.getQualifier()) and index.getType() instanceof UnsignedIntegralType
  or
  exists(RelationalOperation guard, Expr operand, Expr bound, boolean branch |
    guardedIndex(index, guard, operand, branch) and
    exists(stripGuardCasts(operand, false))
  |
    (
      branch = true and operand = guard.getGreaterOperand() and bound = guard.getLesserOperand()
      or
      branch = false and operand = guard.getLesserOperand() and bound = guard.getGreaterOperand()
    ) and
    (
      dimensionBound(bound, access, dimension, "GetLowerBound")
      or
      zeroBasedArray(access.getQualifier()) and
      exists(int value | value = bound.getIntValue() |
        value >= 0
        or
        value = -1 and
        (
          branch = true and guard.isStrict()
          or
          branch = false and not guard.isStrict()
        )
      )
    )
  )
  or
  exists(RelationalOperation guard, Expr indexOperand, Expr boundOperand, boolean branch |
    guardedIndex(index, guard, indexOperand, branch) and
    unsignedCastUpperBound(guard, indexOperand, boundOperand, branch) and
    isArrayLength(boundOperand, access, dimension)
  )
}

/** An array index expression that is not checked against both array bounds. */
private class UncheckedArrayIndex extends Expr {
  UncheckedArrayIndex() {
    exists(ArrayAccess aa, int dimension |
      this = aa.getIndex(dimension) and
      this.getType() instanceof IntegralType and
      not (upperBoundChecked(aa, this, dimension) and lowerBoundChecked(aa, this, dimension))
    )
  }
}

module ImproperArrayIndexConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) { source instanceof ActiveThreatModelSource }

  predicate isSink(DataFlow::Node sink) { sink.asExpr() instanceof UncheckedArrayIndex }

  predicate observeDiffInformedIncrementalMode() { any() }
}

module ImproperArrayIndex = TaintTracking::Global<ImproperArrayIndexConfig>;

from ImproperArrayIndex::PathNode source, ImproperArrayIndex::PathNode sink
where ImproperArrayIndex::flowPath(source, sink)
select sink.getNode(), source, sink,
  "This array index depends on a $@ and is not checked against the array bounds.", source.getNode(),
  "user-provided value"
