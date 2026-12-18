/**
 * @name Uncontrolled data used in path expression (extended)
 * @description Accessing paths influenced by users can allow an attacker to access unexpected resources.
 *              Extends `cs/path-injection` so that null checks and checks on a single character or the
 *              length of a path are not treated as path validation, and so that the currently modeled
 *              `StreamReader` and `System.Web.HttpResponse` path sinks are included.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 7.5
 * @precision high
 * @id githubsecuritylab/cs/path-injection-extended
 * @tags security
 *       experimental
 *       external/cwe/cwe-022
 *       external/cwe/cwe-023
 *       external/cwe/cwe-036
 *       external/cwe/cwe-073
 *       external/cwe/cwe-099
 */

import csharp
import security.TaintedPathExtendedQuery
import TaintedPathExtended::PathGraph

from TaintedPathExtended::PathNode source, TaintedPathExtended::PathNode sink
where TaintedPathExtended::flowPath(source, sink)
select sink.getNode(), source, sink, "This path depends on a $@.", source.getNode(),
  "user-provided value"
