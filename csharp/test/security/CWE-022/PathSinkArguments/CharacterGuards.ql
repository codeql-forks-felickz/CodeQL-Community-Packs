import csharp
import security.TaintedPathExtendedQuery

from MethodCall call, string label, string classification
where
  call.getTarget().hasFullyQualifiedName("", "CharacterGuards", "Observe") and
  label = call.getArgument(1).(StringLiteral).getValue() and
  (
    if exists(StrongPathCheck check | check.asExpr() = call.getArgument(0))
    then classification = "sanitized"
    else classification = "not sanitized"
  )
select label, classification
