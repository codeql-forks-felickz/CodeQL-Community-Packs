/**
 * Provides a taint-tracking configuration for reasoning about stored cross-site
 * scripting (XSS) vulnerabilities, where data read back from a database is
 * written to HTML or JavaScript.
 */

import csharp
private import semmle.code.csharp.security.dataflow.XSSQuery as Xss
private import semmle.code.csharp.security.dataflow.XSSSinks as XssSinks
private import semmle.code.csharp.security.dataflow.flowsources.Stored

/**
 * A taint-tracking configuration for stored XSS.
 *
 * Sources are database reads (Entity Framework mapped properties, data readers,
 * raw SQL queries and `database` source models), independently of the threat
 * models enabled for the analysis. Sinks and sanitizers are shared with the
 * standard `cs/web/xss` query, with an additional sink for Web Forms
 * `Literal.Text`.
 */
module StoredXssConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) {
    source instanceof DatabaseInputSource and not isConstantInMemoryEntityRead(source)
  }

  predicate isSink(DataFlow::Node sink) { sink instanceof XssSinks::Sink }

  predicate isBarrier(DataFlow::Node node) { node instanceof Xss::Sanitizer }

  predicate observeDiffInformedIncrementalMode() { any() }
}

/**
 * Holds when `source` reads a property of an entity that is created in the same
 * callable by an object creation, never escapes, and whose property is only ever
 * given compile-time constant values, including during initialization. Other
 * accesses to the entity must not invoke custom accessors.
 */
private predicate isConstantInMemoryEntityRead(DataFlow::Node source) {
  exists(PropertyRead read, Property property, Expr entity, ObjectCreation creation |
    source.asExpr() = read and
    read.getTarget() = property and
    entity = read.getQualifier() and
    (
      entity = creation
      or
      exists(LocalVariable local, LocalVariableDeclExpr declaration |
        entity.(LocalVariableAccess).getTarget() = local and
        declaration = local.getVariableDeclExpr() and
        declaration.getInitializer() = creation and
        forall(LocalVariableAccess access | access.getTarget() = local |
          access = declaration.getAccess() or
          exists(PropertyAccess propertyAccess |
            propertyAccess = access.getParent() and
            propertyAccess.getQualifier() = access and
            propertyAccess.getProperty().isAutoImplemented()
          )
        ) and
        forall(Assignment assignment |
          assignment.getLeftOperand().(PropertyAccess).getTarget() = property and
          assignment
              .getLeftOperand()
              .(PropertyAccess)
              .getQualifier()
              .(LocalVariableAccess)
              .getTarget() = local
        |
          assignment.getRightOperand().hasValue() and not assignment instanceof AssignOperation
        )
      )
    ) and
    creation.getTarget().isCompilerGenerated() and
    creation.getObjectType().(Class).getBaseClass() instanceof ObjectType and
    property.getDeclaringType() = creation.getObjectType() and
    property.isAutoImplemented() and
    not exists(Expr initializer |
      initializer = property.getInitializer() and not initializer.hasValue()
    ) and
    forall(Expr initializer | initializer = creation.getInitializer().getAChild() |
      exists(MemberInitializer memberInitializer, Member member |
        initializer = memberInitializer and
        member = memberInitializer.getInitializedMember() and
        (member instanceof Field or member.(Property).isAutoImplemented()) and
        not memberInitializer.getRightOperand() instanceof ObjectOrCollectionInitializer and
        (member != property or memberInitializer.getRightOperand().hasValue())
      )
    )
  )
}

/**
 * An expression assigned to `System.Web.UI.WebControls.Literal.Text`.
 */
private class LiteralTextSink extends XssSinks::Sink {
  LiteralTextSink() {
    exists(Property textProperty, PropertyAccess textAccess, Assignment textAssignment |
      textProperty.getDeclaringType().getNamespace().getFullName() = "System.Web.UI.WebControls" and
      textProperty.getDeclaringType().getName() = "Literal" and
      textProperty.hasName("Text") and
      this.getExpr() = textProperty.getSetter().getParameter(0).getAnAssignedArgument() and
      textAssignment.getLeftOperand() = textAccess and
      textAccess.getProperty() = textProperty and
      textAssignment.getRightOperand() = this.getExpr() and
      not hasDefinitelyEncodedMode(textAccess, textAssignment.getEnclosingCallable())
    )
  }
}

/** A `LiteralMode.Encode` enum value. */
private class LiteralModeEncode extends EnumConstant {
  LiteralModeEncode() {
    this.hasFullyQualifiedName("System.Web.UI.WebControls", "LiteralMode", "Encode")
  }
}

/**
 * An indexer read from a row in a DataSet returned by a helper that fills a
 * newly-created DataSet with DbDataAdapter.Fill.
 */
private class FilledDataRowIndexerSource extends DatabaseInputSource {
  FilledDataRowIndexerSource() {
    exists(
      IndexerRead itemAccess, ForEachStmt rowLoop, LocalVariable row, LocalVariable dataSet,
      LocalVariableAccess dataSetAccess
    |
      this.asExpr() = itemAccess and
      itemAccess.getIndexer().getDeclaringType().hasFullyQualifiedName("System.Data", "DataRow") and
      itemAccess.getQualifier().(LocalVariableAccess).getTarget() = row and
      rowLoop.getVariable() = row and
      row.getType().hasFullyQualifiedName("System.Data", "DataRow") and
      itemAccess.getParent*() = rowLoop and
      isFilledDataSetRows(rowLoop.getIterableExpr(), rowLoop.getEnclosingCallable(), dataSet,
        dataSetAccess)
    )
  }
}

/**
 * Holds when this exact `DataSet.Tables[*].Rows` collection belongs to a local
 * initialized from a helper that fills and returns that same new DataSet.
 */
private predicate isFilledDataSetRows(
  Expr collection, Callable caller, LocalVariable dataSet, LocalVariableAccess dataSetAccess
) {
  exists(
    PropertyAccess rowsAccess, IndexerAccess tableAccess, PropertyAccess tablesAccess,
    LocalVariableDeclExpr dataSetDeclaration, MethodCall helperCall, Callable helper,
    LocalVariable filledDataSet, LocalVariableDeclExpr filledDataSetDeclaration,
    LocalVariableAccess filledDataSetDeclarationAccess, ObjectCreation dataSetCreation,
    MethodCall fillCall, LocalVariableAccess fillArgument, ExprStmt fillStatement,
    ReturnStmt returnStatement, LocalVariableAccess returnAccess, BlockStmt helperBody,
    int fillIndex, int returnIndex
  |
    collection = rowsAccess and
    rowsAccess.getProperty().hasName("Rows") and
    rowsAccess.getProperty().getDeclaringType().hasFullyQualifiedName("System.Data", "DataTable") and
    rowsAccess.getQualifier() = tableAccess and
    tableAccess
        .getIndexer()
        .getDeclaringType()
        .hasFullyQualifiedName("System.Data", "DataTableCollection") and
    tableAccess.getQualifier() = tablesAccess and
    tablesAccess.getProperty().hasName("Tables") and
    tablesAccess.getProperty().getDeclaringType().hasFullyQualifiedName("System.Data", "DataSet") and
    tablesAccess.getQualifier() = dataSetAccess and
    dataSetAccess.getTarget() = dataSet and
    dataSet.getCallable() = caller and
    dataSet.getType().hasFullyQualifiedName("System.Data", "DataSet") and
    dataSetDeclaration = dataSet.getVariableDeclExpr() and
    dataSetDeclaration.getInitializer() = helperCall and
    helperCall.getEnclosingCallable() = caller and
    helperCall.getTarget() = helper and
    helper.getReturnType().hasFullyQualifiedName("System.Data", "DataSet") and
    helper.getCyclomaticComplexity() = 1 and
    filledDataSet.getCallable() = helper and
    filledDataSet.getType().hasFullyQualifiedName("System.Data", "DataSet") and
    filledDataSetDeclaration = filledDataSet.getVariableDeclExpr() and
    filledDataSetDeclaration.getInitializer() = dataSetCreation and
    dataSetCreation.getObjectType().hasFullyQualifiedName("System.Data", "DataSet") and
    filledDataSetDeclarationAccess = filledDataSetDeclaration.getAccess() and
    fillCall.getEnclosingCallable() = helper and
    fillCall.getTarget().hasName("Fill") and
    fillCall
        .getTarget()
        .getDeclaringType()
        .hasFullyQualifiedName("System.Data.Common", "DbDataAdapter") and
    fillCall.getTarget().getParameter(0).getType().hasFullyQualifiedName("System.Data", "DataSet") and
    fillCall.getControlFlowNode().postDominates(helper.getEntryPoint()) and
    fillArgument = fillCall.getArgument(0).(LocalVariableAccess) and
    fillArgument.getTarget() = filledDataSet and
    fillStatement = fillCall.getEnclosingStmt() and
    fillStatement.getExpr() = fillCall and
    returnStatement.getEnclosingCallable() = helper and
    returnAccess = returnStatement.getExpr().(LocalVariableAccess) and
    returnAccess.getTarget() = filledDataSet and
    helperBody = helper.getStatementBody() and
    fillStatement.getParent() = helperBody and
    returnStatement.getParent() = helperBody and
    helperBody.getStmt(fillIndex) = fillStatement and
    helperBody.getStmt(returnIndex) = returnStatement and
    fillIndex < returnIndex and
    forall(ReturnStmt otherReturn | otherReturn.getEnclosingCallable() = helper |
      otherReturn = returnStatement
    ) and
    forall(LocalVariableAccess access | access.getTarget() = filledDataSet |
      access = filledDataSetDeclarationAccess or
      access = fillArgument or
      access = returnAccess
    ) and
    forall(LocalVariableAccess access | access.getTarget() = dataSet |
      access = dataSetDeclaration.getAccess() or
      access = dataSetAccess
    )
  )
}

/**
 * Holds when this exact Text write is to a newly-created local Literal whose
 * only uses are this Text write, one unconditional assignment of Encode mode,
 * and optional direct renders dominated by the Encode assignment.
 */
private predicate hasDefinitelyEncodedMode(PropertyAccess textAccess, Callable callable) {
  exists(
    LocalVariable literal, LocalVariableDeclExpr declaration, ObjectCreation creation,
    PropertyAccess modeAccess, Assignment modeAssignment
  |
    literal = textAccess.getQualifier().(LocalVariableAccess).getTarget() and
    literal.getCallable() = callable and
    declaration = literal.getVariableDeclExpr() and
    declaration.getInitializer() = creation and
    creation.getObjectType().hasFullyQualifiedName("System.Web.UI.WebControls", "Literal") and
    modeAccess.getQualifier().(LocalVariableAccess).getTarget() = literal and
    modeAccess.getProperty().hasName("Mode") and
    modeAccess
        .getProperty()
        .getDeclaringType()
        .hasFullyQualifiedName("System.Web.UI.WebControls", "Literal") and
    modeAssignment.getLeftOperand() = modeAccess and
    modeAssignment.getRightOperand().(FieldAccess).getTarget() instanceof LiteralModeEncode and
    modeAssignment.getEnclosingCallable() = callable and
    modeAssignment.getEnclosingStmt() instanceof ExprStmt and
    modeAssignment.getEnclosingStmt().(ExprStmt).getExpr() = modeAssignment and
    modeAssignment.getControlFlowNode().postDominates(callable.getEntryPoint()) and
    not exists(Stmt parent |
      modeAssignment.getParent*() = parent and
      (
        parent instanceof SelectionStmt or
        parent instanceof LoopStmt or
        parent instanceof TryStmt or
        parent instanceof CatchClause
      )
    ) and
    forall(LocalVariableAccess access | access.getTarget() = literal |
      access = declaration.getAccess() or
      access = modeAccess.getQualifier() or
      access = textAccess.getQualifier() or
      isRenderAfterEncoding(access, modeAssignment, textAccess)
    )
  )
}

/**
 * Holds when `access` directly renders the Literal after Encode mode has been
 * set on every path. Attaching the control exposes it to other code.
 */
private predicate isRenderAfterEncoding(
  LocalVariableAccess access, Assignment modeAssignment, PropertyAccess textAccess
) {
  exists(MethodCall render |
    render.getQualifier() = access and
    render.getTarget().hasName("RenderControl") and
    render.getTarget().getDeclaringType().hasFullyQualifiedName("System.Web.UI", "Control") and
    forex(ControlFlowNode renderNode | renderNode = render.getControlFlowNode() |
      modeAssignment.getControlFlowNode().strictlyDominates(renderNode) and
      textAccess.getControlFlowNode().getASuccessor+() = renderNode and
      not renderNode.getASuccessor+() =
        [modeAssignment.getControlFlowNode(), textAccess.getControlFlowNode()]
    )
  )
}

/** Taint tracking for stored XSS vulnerabilities. */
module StoredXssFlow = TaintTracking::Global<StoredXssConfig>;
