/**
 * @name Credentialed CORS Misconfiguration
 * @description Allowing any origin while allowing credentials may result in security issues as third party website may be able to
 *              access private resources.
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

from CorsPolicyBuilderCall credentials, CorsPolicyBuilderCall anyOrigin
where corsMisconfigurationCredentials(credentials, anyOrigin)
select credentials, "This CORS policy allows credentials for $@.", anyOrigin, "any origin"
