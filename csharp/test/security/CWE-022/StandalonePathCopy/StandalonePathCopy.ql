import csharp
import security.TaintedPathExtendedQuery

from LocalVariableRead read
where
  read.getTarget().hasName(["rebuilt", "guardedRebuilt", "lettersOnly"]) and
  TaintedPathExtended::flow(_, DataFlow::exprNode(read))
select read.getTarget().getName()
