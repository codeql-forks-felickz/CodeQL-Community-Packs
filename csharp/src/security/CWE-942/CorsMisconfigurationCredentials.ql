/**
 * @name Credentialed CORS Misconfiguration
 * @description Allowing any origin or the literal null origin while allowing credentials may let third-party websites access private resources.
 * @kind problem
 * @problem.severity error
 * @security-severity 7.5
 * @precision high
 * @id cs/web/cors-misconfiguration-credentials
 * @tags security
 *       experimental
 *       external/cwe/cwe-942
 */

import csharp
import CorsMisconfigurationLib

from CorsPolicyBuilderCall credentials, Expr anyOrigin, string originKind
where
  corsMisconfigurationCredentials(credentials, anyOrigin, originKind)
  or
  corsConstructorNullCredentials(credentials, anyOrigin) and originKind = "null origin"
select credentials, "This CORS policy allows credentials for $@.", anyOrigin, originKind
