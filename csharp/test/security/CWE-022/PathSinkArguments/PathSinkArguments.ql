import csharp
import security.TaintedPathExtendedQuery

from Sink sink, StringLiteral argument
where argument = sink.asExpr() and argument.getEnclosingCallable().hasName("Check")
select argument.getValue()
