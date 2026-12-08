/**
 * @name Insecure direct object reference without ownership check
 * @description Using a user-controlled identifier (request parameter, cookie or route value)
 *              to select a database record, without checking that the current user is
 *              allowed to access that record, allows an attacker to read or modify other
 *              users' data.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 8.1
 * @precision medium
 * @id githubsecuritylab/cs/idor-access-control
 * @tags security
 *       experimental
 *       external/cwe/cwe-566
 *       external/cwe/cwe-639
 */

import csharp
import semmle.code.csharp.dataflow.FlowSummary
import semmle.code.csharp.frameworks.system.linq.Expressions
import semmle.code.csharp.security.dataflow.flowsources.FlowSources
import semmle.code.csharp.security.dataflow.SqlInjectionQuery as SqlInjection

/** Models evaluation of EF Core async predicates, including captured variables. */
private class EfAsyncPredicateSummary extends SummarizedCallable::Range {
  EfAsyncPredicateSummary() {
    this.getDeclaringType()
        .hasFullyQualifiedName("Microsoft.EntityFrameworkCore", "EntityFrameworkQueryableExtensions") and
    this.getName().regexpMatch(".*Async(`\\d+)?") and
    this.getParameter(1).getType() instanceof SystemLinqExpressions::DelegateExtType
  }

  override predicate propagatesFlow(
    string input, string output, boolean preservesValue, Provenance provenance, boolean isExact,
    string model
  ) {
    input = "Argument[1]" and
    output = "Argument[1].Parameter[delegate-self]" and
    preservesValue = true and
    provenance = "manual" and
    isExact = true and
    model = "EfAsyncPredicateSummary"
  }
}

/** Holds if `name` looks like the name of a record identifier, such as `id`, `recordKey` or `orderNumber`. */
bindingset[name]
predicate isIdentifierName(string name) {
  not isNonRecordIdentifierName(name) and
  (
    name.toLowerCase()
        .regexpMatch("^(id|ids|idx|key|slug|guid|uuid|number|num|account|accounts|acct)$")
    or
    name.toLowerCase()
        .regexpMatch("^(user|customer|account|order|invoice|record)(id|ids|number|num)$")
    or
    name.toLowerCase()
        .regexpMatch(".*[-_](id|ids|idx|key|slug|guid|uuid|number|num|account|accounts|acct)$")
    or
    name.regexpMatch(".*(Id|ID|Ids|IDs|Idx|IDX|Key|Slug|Guid|GUID|Uuid|UUID|Number|Num|Account|Accounts|Acct)$")
  )
}

/** Holds if separators can be removed from `name` to produce a known non-record key. */
bindingset[name]
private predicate isNonRecordIdentifierName(string name) {
  name.toLowerCase().regexpMatch("^s[-_]*o[-_]*r[-_]*t[-_]*k[-_]*e[-_]*y$")
  or
  name.toLowerCase().regexpMatch("^p[-_]*a[-_]*g[-_]*e[-_]*n[-_]*u[-_]*m[-_]*b[-_]*e[-_]*r$")
  or
  name.toLowerCase().regexpMatch("^p[-_]*a[-_]*g[-_]*e[-_]*i[-_]*n[-_]*d[-_]*e[-_]*x$")
  or
  name.toLowerCase().regexpMatch("^p[-_]*a[-_]*g[-_]*e[-_]*s[-_]*i[-_]*z[-_]*e$")
  or
  name.toLowerCase().regexpMatch("^a[-_]*p[-_]*i[-_]*k[-_]*e[-_]*y$")
  or
  name.toLowerCase().regexpMatch("^a[-_]*c[-_]*c[-_]*e[-_]*s[-_]*s[-_]*k[-_]*e[-_]*y$")
}

/** Holds if the callable containing `sink` is a lambda that references the current user. */
private predicate referencesCurrentUserInSinkLambda(Expr sink) {
  exists(LambdaExpr lambda | lambda = sink.getEnclosingCallable() and referencesCurrentUser(lambda))
}

/** Gets the qualifier of the keyed lookup `c`, such as `Request.Params` in `Request.Params["id"]`. */
private Expr getKeyedLookupQualifier(Call c) {
  result = c.(IndexerCall).getQualifier()
  or
  c.(MethodCall).getTarget().hasName(["Get", "GetValues"]) and
  result = c.(MethodCall).getQualifier()
}

/**
 * A user-controlled value that names a record identifier: either a remote parameter with an
 * identifier-like name, or a keyed lookup such as `Request.Cookies["userId"]` or
 * `Request.Params.Get("id")` on remote input.
 */
class IdentifierSource extends DataFlow::Node {
  IdentifierSource() {
    exists(ActiveThreatModelSource src |
      isIdentifierName(src.asParameter().getName()) and
      this = src
      or
      exists(Call c |
        isIdentifierName(c.getArgument(0).getValue()) and
        TaintTracking::localTaint(src, DataFlow::exprNode(getKeyedLookupQualifier(c))) and
        this.asExpr() = c
      )
    )
  }
}

/** Holds if `t` is a standard ADO.NET type or implements a shared ADO.NET command/parameter interface. */
private predicate isDataType(ValueOrRefType t) {
  t.getNamespace().getFullName().regexpMatch("(System|Microsoft)\\.Data(\\..*)?")
  or
  t.getABaseType*().hasFullyQualifiedName("System.Data", ["IDbCommand", "IDataParameterCollection"])
}

/** Holds if `t` is a database command parameter type, such as `SqlParameter`. */
private predicate isDbParameterType(ValueOrRefType t) {
  t.getABaseType*().hasFullyQualifiedName("System.Data", "IDataParameter")
  or
  isDataType(t) and t.getName().matches("%Parameter")
}

/** Gets the normalized name of a simple SQL parameter. */
private string getParameterName(StringLiteral name) {
  name.getValue().toLowerCase().regexpMatch("^@?[a-z_][a-z0-9_]*$") and
  (
    name.getValue().toLowerCase().regexpMatch("^@[a-z_][a-z0-9_]*$") and
    result = name.getValue().toLowerCase()
    or
    name.getValue().toLowerCase().regexpMatch("^[a-z_][a-z0-9_]*$") and
    result = "@" + name.getValue().toLowerCase()
  )
}

/** Holds if `commandText` is a known inline SQL statement. */
private predicate isKnownSqlStatement(StringLiteral commandText) {
  commandText.getValue().toLowerCase().regexpMatch("(?is)^\\s*(select|insert|update|delete)\\b.*")
}

/** Holds if `command` is configured to execute a stored procedure. */
private predicate isStoredProcedureCommand(LocalVariable command) {
  exists(
    AssignExpr assignment, PropertyAccess commandType, LocalVariableAccess commandAccess,
    FieldAccess storedProcedure
  |
    commandType = assignment.getLeftOperand() and
    commandType.getTarget().hasName("CommandType") and
    commandAccess = commandType.getQualifier() and
    commandAccess.getTarget() = command and
    storedProcedure = assignment.getRightOperand() and
    storedProcedure.getTarget().hasName("StoredProcedure")
  )
}

/** Holds if `commandText` is not reassigned in the parameter call's callable. */
private predicate commandTextIsUnchanged(
  LocalVariable command, LocalVariableDeclAndInitExpr declaration, Call parameterCall
) {
  declaration.getVariable() = command and
  declaration.getEnclosingCallable() = parameterCall.getEnclosingCallable() and
  not exists(Assignment assignment, PropertyAccess commandText |
    assignment.getEnclosingCallable() = parameterCall.getEnclosingCallable() and
    commandText = assignment.getLeftOperand() and
    commandText.getTarget().hasName("CommandText") and
    isAliasOfCommand(commandText.getQualifier().(LocalVariableAccess).getTarget(), command)
  ) and
  not exists(AssignExpr assignment, LocalVariableAccess commandAccess |
    assignment.getEnclosingCallable() = parameterCall.getEnclosingCallable() and
    commandAccess = assignment.getLeftOperand() and
    commandAccess.getTarget() = command
  )
}

/** Holds if `alias` is the command variable or a local alias of it. */
private predicate isAliasOfCommand(LocalVariable alias, LocalVariable command) {
  alias = command
  or
  exists(LocalVariableDeclAndInitExpr declaration, LocalVariableAccess source |
    declaration.getVariable() = alias and
    source = declaration.getInitializer() and
    isAliasOfCommand(source.getTarget(), command)
  )
  or
  exists(AssignExpr assignment, LocalVariableAccess target, LocalVariableAccess source |
    target = assignment.getLeftOperand() and
    target.getTarget() = alias and
    source = assignment.getRightOperand() and
    isAliasOfCommand(source.getTarget(), command)
  )
}

/**
 * Holds if an AddWithValue parameter is known not to select an existing record.
 * Unknown command text and stored procedures deliberately do not satisfy this predicate.
 */
private predicate isKnownNonSelectionParameter(Call addWithValue) {
  exists(
    PropertyAccess parameters, LocalVariableAccess commandAccess, LocalVariable commandVariable,
    LocalVariableDeclAndInitExpr declaration, ObjectCreation command, StringLiteral commandText,
    StringLiteral parameterName
  |
    addWithValue instanceof MethodCall and
    addWithValue.getTarget().hasName("AddWithValue") and
    parameters = addWithValue.(MethodCall).getQualifier() and
    parameters.getTarget().hasName("Parameters") and
    commandAccess = parameters.getQualifier() and
    commandVariable = commandAccess.getTarget() and
    commandTextIsUnchanged(commandVariable, declaration, addWithValue) and
    command = declaration.getInitializer() and
    isDataType(command.getObjectType()) and
    command.getObjectType().getName() = "SqlCommand" and
    commandText = command.getArgument(0) and
    parameterName = addWithValue.getArgument(0) and
    isKnownSqlStatement(commandText) and
    not isStoredProcedureCommand(declaration.getVariable()) and
    exists(string parameter |
      parameter = getParameterName(parameterName) and
      (
        not commandText
                .getValue()
                .toLowerCase()
                .regexpMatch("(?s).*?(?<![a-z0-9_@])" + parameter + "(?![a-z0-9_]).*")
        or
        isSimpleInsertSql(commandText) and
        commandText
            .getValue()
            .toLowerCase()
            .regexpMatch("^\\s*insert\\s+into\\s+[a-z0-9_.\\[\\]]+\\s*\\([^()'\"/;]*\\)\\s*values\\s*\\([^()'\"/;]*"
                + parameter + "\\b[^()'\"/;]*\\)\\s*;?\\s*$")
      )
    )
  )
}

/** Holds if `eq` is used only as a Boolean value in a Queryable projection. */
private predicate isBooleanQueryableProjection(EqualityOperation eq) {
  exists(MethodCall query, LambdaExpr lambda |
    query.getTarget().getName().regexpMatch("^(Select|SelectMany)(<.*>)?$") and
    lambda = query.getAnArgument() and
    eq.getEnclosingCallable() = lambda and
    (
      lambda.getBody() = eq
      or
      exists(AnonymousObjectCreation projection, MemberInitializer initializer |
        projection = lambda.getBody() and
        forall(MemberInitializer member |
          member = projection.getInitializer().getAMemberInitializer()
        |
          member.getRightOperand().getType() instanceof BoolType
        ) and
        initializer = projection.getInitializer().getAMemberInitializer() and
        initializer.getRightOperand() = eq
      )
    )
  )
}

/** Holds if `parameter` is attached to an ADO.NET command's parameter collection. */
private predicate isAttachedDbParameter(Expr parameter) {
  exists(MethodCall add, PropertyAccess parameters, Expr attachedParameter, Expr origin |
    add.getTarget().hasName("Add") and
    parameters = add.getQualifier() and
    parameters.getTarget().hasName("Parameters") and
    isDataType(parameters.getQualifier().getType()) and
    attachedParameter = add.getArgument(0) and
    isDbParameterOriginAt(parameter, origin, parameter) and
    isDbParameterOriginAt(attachedParameter, origin, attachedParameter)
  )
  or
  exists(MethodCall add, PropertyAccess parameters, Expr origin |
    add.getTarget().hasName(["Add", "AddWithValue"]) and
    parameters = add.getQualifier() and
    parameters.getTarget().hasName("Parameters") and
    isDataType(parameters.getQualifier().getType()) and
    isDbParameterOriginAt(parameter, origin, parameter) and
    isDbParameterOriginAt(add, origin, add)
  )
  or
  exists(
    MethodCall addRange, PropertyAccess parameters, ArrayCreation array, Expr element, Expr origin
  |
    addRange.getTarget().hasName("AddRange") and
    parameters = addRange.getQualifier() and
    parameters.getTarget().hasName("Parameters") and
    isDataType(parameters.getQualifier().getType()) and
    array = addRange.getArgument(0) and
    element.getParent*() = array and
    isDbParameterOriginAt(parameter, origin, parameter) and
    isDbParameterOriginAt(element, origin, element)
  )
}

/** Holds if `first` occurs before `second` in source order. */
private predicate sourcePrecedes(Expr first, Expr second) {
  first.getLocation().getStartLine() < second.getLocation().getStartLine()
  or
  first.getLocation().getStartLine() = second.getLocation().getStartLine() and
  first.getLocation().getStartColumn() < second.getLocation().getStartColumn()
}

/** Resolves a parameter local or alias to the object assigned before `point`. */
private predicate isDbParameterOriginAt(Expr parameter, Expr origin, Expr point) {
  parameter = origin and
  (origin instanceof ObjectCreation or origin instanceof MethodCall)
  or
  exists(LocalVariableAccess local, LocalVariableDeclAndInitExpr declaration |
    parameter = local and
    declaration.getVariable() = local.getTarget() and
    sourcePrecedes(declaration, point) and
    not exists(Assignment assignment, LocalVariableAccess target |
      assignment != declaration and
      target = assignment.getLeftOperand() and
      target.getTarget() = local.getTarget() and
      sourcePrecedes(declaration, assignment) and
      sourcePrecedes(assignment, point)
    ) and
    isDbParameterOriginAt(declaration.getInitializer(), origin, declaration.getInitializer())
  )
  or
  exists(LocalVariableAccess local, Assignment assignment, LocalVariableAccess target |
    parameter = local and
    target = assignment.getLeftOperand() and
    target.getTarget() = local.getTarget() and
    sourcePrecedes(assignment, point) and
    not exists(Assignment laterAssignment, LocalVariableAccess laterTarget |
      laterAssignment != assignment and
      laterTarget = laterAssignment.getLeftOperand() and
      laterTarget.getTarget() = local.getTarget() and
      sourcePrecedes(assignment, laterAssignment) and
      sourcePrecedes(laterAssignment, point)
    ) and
    isDbParameterOriginAt(assignment.getRightOperand(), origin, assignment.getRightOperand())
  )
}

/** Holds if a query source originates from an in-memory collection. */
private predicate isInMemoryQueryableSource(Expr source) {
  source instanceof ArrayCreation
  or
  exists(MethodCall call |
    source = call and
    (
      call.getTarget().hasFullyQualifiedName("System.Linq", "Enumerable", "Range")
      or
      call.getTarget().getName().regexpMatch("^AsQueryable(<.*>)?$") and
      isInMemoryQueryableSource(call.getArgument(0))
      or
      call.getTarget().getDeclaringType().hasFullyQualifiedName("System.Linq", "Enumerable") and
      isInMemoryQueryableSource(call.getArgument(0))
      or
      call.getTarget().getDeclaringType().hasFullyQualifiedName("System.Linq", "Queryable") and
      call.getTarget()
          .getName()
          .regexpMatch("^(Where|Select|OrderBy|OrderByDescending|ThenBy|ThenByDescending|Skip|Take|Distinct|Reverse|Cast|OfType)(<.*>)?$") and
      isInMemoryQueryableSource(call.getArgument(0))
    )
  )
  or
  exists(LocalVariableAccess local, LocalVariableDeclAndInitExpr declaration |
    source = local and
    declaration.getVariable() = local.getTarget() and
    not exists(Assignment assignment, LocalVariableAccess target |
      assignment != declaration and
      target = assignment.getLeftOperand() and
      target.getTarget() = local.getTarget()
    ) and
    isInMemoryQueryableSource(declaration.getInitializer())
  )
}

/** Holds if `query` operates on an in-memory collection, rather than a database queryable. */
private predicate isInMemoryQueryable(MethodCall query) {
  isInMemoryQueryableSource(query.getArgument(0))
}

/** Holds if a member initializer assigns `value` to an attached parameter object. */
private predicate isAttachedParameterMemberValue(Expr value) {
  exists(MemberInitializer initializer, ObjectCreation parameter |
    initializer.getRightOperand() = value and
    parameter.getInitializer() instanceof ObjectInitializer and
    initializer = parameter.getInitializer().(ObjectInitializer).getAMemberInitializer() and
    isAttachedDbParameter(parameter)
  )
}

/** Holds if `sql` is a simple, comment-free INSERT statement with no batch statements. */
private predicate isSimpleInsertSql(StringLiteral sql) {
  sql.getValue()
      .toLowerCase()
      .regexpMatch("^\\s*insert\\s+into\\s+[a-z0-9_.\\[\\]]+\\s*\\([^()'\"/;]*\\)\\s*values\\s*\\([^()'\"/;]*\\)\\s*;?\\s*$") and
  not sql.getValue().regexpMatch("(?s).*(--|/\\*|\\*/).*")
}

/** Holds if `sql` is statically a simple INSERT, including one numeric value expression. */
private predicate isSimpleInsertSqlExpression(Expr sql) {
  exists(StringLiteral literal | sql = literal and isSimpleInsertSql(literal))
  or
  exists(AddExpr addition, StringLiteral prefix, StringLiteral suffix, Expr value |
    (sql = addition or addition.getParent*() = sql) and
    prefix.getParent*() = addition and
    suffix.getParent*() = addition and
    value.getParent*() = addition and
    value.stripCasts().getType() instanceof IntegralType and
    prefix
        .getValue()
        .toLowerCase()
        .regexpMatch("^\\s*insert\\s+into\\s+[a-z0-9_.\\[\\]]+\\s*\\([^()'\"/;]*\\)\\s*values\\s*\\($") and
    suffix.getValue().regexpMatch("^\\)\\s*;?\\s*$") and
    not exists(StringLiteral other |
      other.getParent*() = addition and other != prefix and other != suffix
    ) and
    not exists(Expr stringValue |
      stringValue.getParent*() = addition and
      stringValue.getType() instanceof StringType and
      not stringValue instanceof AddExpr and
      stringValue != prefix and
      stringValue != suffix and
      not exists(Call parse |
        stringValue.getParent*() = parse and
        parse.getTarget().hasName("Parse") and
        parse.getType() instanceof IntegralType
      )
    )
  )
  or
  exists(LocalVariableAccess local, LocalVariableDeclAndInitExpr declaration |
    sql = local and
    declaration.getVariable() = local.getTarget() and
    not exists(Assignment assignment, LocalVariableAccess target |
      assignment != declaration and
      target = assignment.getLeftOperand() and
      target.getTarget() = local.getTarget()
    ) and
    isSimpleInsertSqlExpression(declaration.getInitializer())
  )
}

/** A value that is used to select a database record. */
class RecordLookupSink extends DataFlow::Node {
  RecordLookupSink() {
    // SQL text
    this instanceof SqlInjection::Sink and
    not isSimpleInsertSqlExpression(this.asExpr()) and
    not exists(EqualityOperation eq |
      this.asExpr() = eq.getAnOperand() and isBooleanQueryableProjection(eq)
    )
    or
    exists(ObjectCreation oc, ValueOrRefType t |
      t = oc.getObjectType() and
      isDataType(t) and
      t.getName().regexpMatch(".*(Command|DataAdapter)") and
      oc.getTarget().getParameter(0).getType() instanceof StringType and
      not isSimpleInsertSqlExpression(oc.getArgument(0)) and
      this.asExpr() = oc.getArgument(0)
    )
    or
    // Values of SQL query parameters: `p.Value = x`, `new SqlParameter("@p", x)`,
    // `cmd.Parameters.AddWithValue("@p", x)`
    exists(AssignExpr ae, PropertyAccess pa |
      pa = ae.getLeftOperand() and
      pa.getTarget().hasName("Value") and
      isDbParameterType(pa.getTarget().getDeclaringType()) and
      isAttachedDbParameter(pa.getQualifier()) and
      this.asExpr() = ae.getRightOperand()
    )
    or
    exists(MemberInitializer initializer |
      initializer.getInitializedMember().getName() = "Value" and
      isAttachedParameterMemberValue(initializer.getRightOperand()) and
      this.asExpr() = initializer.getRightOperand()
    )
    or
    exists(Call c |
      (
        isDbParameterType(c.(ObjectCreation).getObjectType()) and
        (
          exists(LocalVariableDeclAndInitExpr declaration, LocalVariableAccess parameterAccess |
            declaration.getInitializer() = c and
            parameterAccess.getTarget() = declaration.getVariable() and
            isDbParameterOriginAt(parameterAccess, c, parameterAccess) and
            isAttachedDbParameter(parameterAccess)
          )
          or
          isAttachedDbParameter(c)
        )
        or
        c.getTarget().hasName("AddWithValue") and
        isDataType(c.getTarget().getDeclaringType())
      ) and
      c.getTarget().getParameter(1).getType() instanceof ObjectType and
      this.asExpr() = c.getArgument(1) and
      not isKnownNonSelectionParameter(c)
    )
    or
    // Entity Framework: `dbSet.Find(id)`
    exists(MethodCall mc, ValueOrRefType t |
      mc.getTarget().hasName(["Find", "FindAsync"]) and
      t = mc.getTarget().getDeclaringType().getUnboundDeclaration() and
      t.hasFullyQualifiedName(["Microsoft.EntityFrameworkCore", "System.Data.Entity"], "DbSet`1") and
      this.asExpr() = mc.getAnArgument()
    )
    or
    // LINQ-to-database predicates: `dbSet.SingleOrDefault(x => x.Id == id)`
    exists(MethodCall mc, LambdaExpr lambda, EqualityOperation eq |
      (
        mc.getTarget().getDeclaringType().hasFullyQualifiedName("System.Linq", "Queryable")
        or
        mc.getTarget()
            .getDeclaringType()
            .hasFullyQualifiedName("Microsoft.EntityFrameworkCore",
              "EntityFrameworkQueryableExtensions")
      ) and
      not isInMemoryQueryable(mc) and
      lambda = mc.getAnArgument() and
      eq.getEnclosingCallable() = lambda and
      not isBooleanQueryableProjection(eq) and
      this.asExpr() = eq.getAnOperand()
    )
  }
}

/** Holds if `t` represents the current principal or identity. */
private predicate isPrincipalType(ValueOrRefType t) {
  t.getABaseType*().hasFullyQualifiedName("System.Security.Principal", ["IPrincipal", "IIdentity"])
}

/**
 * Holds if `c` refers to the current user, for example via `User.Identity`, a
 * `UserManager`, `IAuthorizationService.AuthorizeAsync`, or a user-keyed session value.
 */
predicate referencesCurrentUser(Callable c) {
  exists(Expr e |
    e.getEnclosingCallable() = c or
    getOutermostEnclosingCallable(e.getEnclosingCallable()) = c
  |
    isPrincipalType(e.getType())
    or
    exists(Call call | call = e |
      call.getTarget().getDeclaringType().getUnboundDeclaration().getName() = "UserManager`1"
      or
      call.getTarget().hasName("AuthorizeAsync") and
      call.getTarget()
          .getDeclaringType()
          .getUnboundDeclaration()
          .hasFullyQualifiedName("Microsoft.AspNetCore.Authorization",
            ["IAuthorizationService", "AuthorizationService", "AuthorizationServiceExtensions"])
    )
    or
    exists(Call call | call = e |
      call.getTarget().getDeclaringType().getName() =
        ["HttpSessionState", "HttpSessionStateBase", "ISession"] and
      call.getTarget().hasName("get_Item") and
      call.getArgument(0)
          .getValue()
          .toLowerCase()
          .regexpMatch(".*(user|customer|member|owner|account|principal).*")
    )
    or
    exists(Call call | call = e |
      call.getTarget()
          .getDeclaringType()
          .hasFullyQualifiedName("Microsoft.AspNetCore.Http", "SessionExtensions") and
      call.getTarget().hasName(["GetString", "GetInt32"]) and
      call.getArgument(1)
          .getValue()
          .toLowerCase()
          .regexpMatch(".*(user|customer|member|owner|account|principal).*")
    )
  )
}

/** Gets the outermost callable that encloses `c`, including through nested anonymous functions. */
private Callable getOutermostEnclosingCallable(Callable c) {
  result = c and not c instanceof AnonymousFunctionExpr
  or
  result = getOutermostEnclosingCallable(c.getEnclosingCallable()) and
  c instanceof AnonymousFunctionExpr
}

/** Holds if another lambda in the same Queryable call chain refers to the current user. */
private predicate referencesCurrentUserInQueryChain(Expr sink) {
  exists(LambdaExpr sinkLambda, MethodCall query, LambdaExpr scopedLambda |
    sinkLambda = sink.getEnclosingCallable() and
    query.getTarget().getDeclaringType().hasFullyQualifiedName("System.Linq", "Queryable") and
    sinkLambda.getParent*() = query and
    scopedLambda.getParent*() = query and
    scopedLambda != sinkLambda and
    referencesCurrentUser(scopedLambda)
  )
}

/** Holds if every nonempty role in `roles` is privileged. */
bindingset[roles]
private predicate areAllRolesPrivileged(string roles) {
  roles.toLowerCase().regexpMatch(".*(admin|superuser).*") and
  roles
      .toLowerCase()
      .regexpMatch("^\\s*(?:[^,]*(admin|superuser)[^,]*)?(?:,\\s*(?:[^,]*(admin|superuser)[^,]*)?)*\\s*$")
}

/** Holds if `c`, or its declaring type, is restricted to an administrator role or policy. */
predicate isRoleRestricted(Callable c) {
  not exists(Attribute anonymous |
    anonymous.getType().getName() = "AllowAnonymousAttribute" and
    (
      anonymous = c.(Attributable).getAnAttribute()
      or
      anonymous = c.getDeclaringType().getABaseType*().getAnAttribute()
    )
  ) and
  (
    exists(Attribute attr |
      attr = c.(Attributable).getAnAttribute() or
      attr = c.getDeclaringType().getABaseType*().getAnAttribute()
    |
      attr.getType().getName() = "AuthorizeAttribute" and
      (
        exists(Expr roles |
          roles = attr.getNamedArgument("Roles") and areAllRolesPrivileged(roles.getValue())
        )
        or
        exists(Expr policy |
          policy = attr.getNamedArgument("Policy") or policy = attr.getConstructorArgument(0)
        |
          policy.getValue().toLowerCase().regexpMatch(".*(admin|superuser).*")
        )
      )
    )
    or
    c.getName().toLowerCase().matches("%admin%")
    or
    c.getDeclaringType().getName().toLowerCase().matches("%admin%")
  )
}

module IdorAccessControlConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) { source instanceof IdentifierSource }

  predicate isSink(DataFlow::Node sink) { sink instanceof RecordLookupSink }

  predicate isBarrier(DataFlow::Node node) { node.getType() instanceof BoolType }

  predicate observeDiffInformedIncrementalMode() { any() }
}

module IdorAccessControlFlow = TaintTracking::Global<IdorAccessControlConfig>;

import IdorAccessControlFlow::PathGraph

from IdorAccessControlFlow::PathNode source, IdorAccessControlFlow::PathNode sink, Callable handler
where
  IdorAccessControlFlow::flowPath(source, sink) and
  handler = getOutermostEnclosingCallable(sink.getNode().getEnclosingCallable()) and
  not referencesCurrentUser(handler) and
  not referencesCurrentUser(getOutermostEnclosingCallable(source.getNode().getEnclosingCallable())) and
  not referencesCurrentUserInSinkLambda(sink.getNode().asExpr()) and
  not referencesCurrentUserInQueryChain(sink.getNode().asExpr()) and
  not isRoleRestricted(handler)
select sink.getNode(), source, sink,
  "This record lookup depends on a $@ without checking that the current user may access the record.",
  source.getNode(), "user-controlled identifier"
