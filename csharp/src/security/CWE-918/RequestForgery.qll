import csharp

module RequestForgery {
  import semmle.code.csharp.controlflow.Guards
  import semmle.code.csharp.frameworks.Format
  import semmle.code.csharp.frameworks.System
  import semmle.code.csharp.security.Sanitizers
  import semmle.code.csharp.security.dataflow.flowsources.FlowSources

  /**
   * A data flow source for server side request forgery vulnerabilities.
   */
  abstract private class Source extends DataFlow::Node { }

  /**
   * A data flow sink for server side request forgery vulnerabilities: the destination
   * of an outgoing request.
   */
  abstract private class Sink extends DataFlow::ExprNode { }

  /**
   * A data flow Barrier that blocks the flow of taint for
   * server side request forgery vulnerabilities.
   */
  abstract private class Barrier extends DataFlow::Node { }

  /**
   * A taint-tracking configuration for detecting server side request forgery vulnerabilities.
   */
  private module RequestForgeryFlowConfig implements DataFlow::ConfigSig {
    predicate isSource(DataFlow::Node source) { source instanceof Source }

    predicate isSink(DataFlow::Node sink) { sink instanceof Sink }

    predicate isBarrier(DataFlow::Node node) { node instanceof Barrier }

    /**
     * Holds if taint flows through a cast to or from an enum type, as enum values can still
     * carry attacker-controlled numbers, for example an octet of an IP address.
     */
    predicate isAdditionalFlowStep(DataFlow::Node pred, DataFlow::Node succ) {
      exists(CastExpr cast | cast = succ.asExpr() and pred.asExpr() = cast.getExpr() |
        cast.getType() instanceof Enum or cast.getExpr().getType() instanceof Enum
      )
    }
  }

  /**
   * A taint-tracking module for detecting server side request forgery vulnerabilities.
   */
  module RequestForgeryFlow = TaintTracking::Global<RequestForgeryFlowConfig>;

  /**
   * A dataflow source for Server Side Request Forgery(SSRF) Vulnerabilities.
   */
  private class ThreatModelSource extends Source instanceof ActiveThreatModelSource { }

  /** Holds if `t` is `System.String` or `System.Uri`. */
  private predicate isUrlType(Type t) {
    t instanceof StringType or
    t.(Class).hasFullyQualifiedName("System", "Uri")
  }

  /**
   * An url argument to a `HttpRequestMessage(method, url)` constructor call, including a
   * `base(method, url)` constructor initializer of a subclass, taken as a sink for Server
   * Side Request Forgery(SSRF) Vulnerabilities.
   */
  private class SystemWebHttpRequestMessageSink extends Sink {
    SystemWebHttpRequestMessageSink() {
      exists(Call call, Constructor c |
        c = call.getTarget() and
        c.getDeclaringType().hasFullyQualifiedName("System.Net.Http", "HttpRequestMessage") and
        isUrlType(c.getParameter(1).getType()) and
        this.getExpr() = call.getArgument(1)
      )
    }
  }

  /**
   * An argument to a `WebRequest.Create`, `WebRequest.CreateHttp` or
   * `WebRequest.CreateDefault` call taken as a sink for Server Side Request Forgery(SSRF)
   * Vulnerabilities.
   */
  private class SystemNetWebRequestCreateSink extends Sink {
    SystemNetWebRequestCreateSink() {
      exists(MethodCall mc, Method m |
        m = mc.getTarget() and
        m.getDeclaringType().hasFullyQualifiedName("System.Net", "WebRequest") and
        m.hasName(["Create", "CreateHttp", "CreateDefault"]) and
        this.getExpr() = mc.getArgument(0)
      )
    }
  }

  /**
   * The url argument to a request method of a `System.Net.Http.HttpClient` object (or a
   * subclass), for example `GetAsync(url)`, taken as a sink for Server Side Request
   * Forgery(SSRF) Vulnerabilities.
   */
  private class SystemNetHttpClientSink extends Sink {
    SystemNetHttpClientSink() {
      exists(MethodCall mc, Method m |
        m = mc.getTarget() and
        m.getDeclaringType().getABaseType*().hasFullyQualifiedName("System.Net.Http", "HttpClient") and
        m.hasName([
            "DeleteAsync", "GetAsync", "GetByteArrayAsync", "GetStreamAsync", "GetStringAsync",
            "PatchAsync", "PostAsync", "PutAsync"
          ]) and
        isUrlType(m.getParameter(0).getType()) and
        this.getExpr() = mc.getArgument(0)
      )
    }
  }

  /**
   * The address argument to a request method of a `System.Net.WebClient` object (or a
   * subclass), for example `DownloadString(url)`, `UploadString(url, data)` or
   * `OpenRead(url)`, taken as a sink for Server Side Request Forgery(SSRF) Vulnerabilities.
   */
  private class SystemNetWebClientSink extends Sink {
    SystemNetWebClientSink() {
      exists(MethodCall mc, Method m |
        m = mc.getTarget() and
        m.getDeclaringType().getABaseType*().hasFullyQualifiedName("System.Net", "WebClient") and
        m.getName()
            .regexpMatch("(Download(Data|File|String)|Upload(Data|File|String|Values)|Open(Read|Write))(Async|TaskAsync)?") and
        m.getParameter(0).hasName(["address", "uri"]) and
        isUrlType(m.getParameter(0).getType()) and
        this.getExpr() = mc.getArgument(0)
      )
    }
  }

  /**
   * A value assigned to `HttpClient.BaseAddress`, `WebClient.BaseAddress` or
   * `HttpRequestMessage.RequestUri` taken as a sink for Server Side Request Forgery(SSRF)
   * Vulnerabilities.
   */
  private class SystemNetClientBaseAddressSink extends Sink {
    SystemNetClientBaseAddressSink() {
      exists(Property p |
        p.hasFullyQualifiedName("System.Net.Http", "HttpClient", "BaseAddress") or
        p.hasFullyQualifiedName("System.Net", "WebClient", "BaseAddress") or
        p.hasFullyQualifiedName("System.Net.Http", "HttpRequestMessage", "RequestUri")
      |
        this.getExpr() = p.getAnAssignedValue()
      )
    }
  }

  /**
   * Holds if `s` is a constant URL prefix that fixes the host of the request, so that
   * user input appended to it can only influence the path or query. This is either an
   * absolute URL prefix that names a host, for example `"https://api.example.com/"` or
   * `"https://api.example.com?q="`, or a scheme-less prefix that starts with a host,
   * for example `"www.example.com/"`. A scheme-only prefix such as `"https://"` does not
   * fix the host.
   */
  bindingset[s]
  private predicate isHostFixingPrefix(string s) {
    s.regexpMatch("(?is)(?:[a-z][a-z0-9+.-]*://[^/?#@\\\\]+|[^/?#@\\\\:]+(?::[0-9]+)?)[/?#].*")
  }

  /**
   * Holds if `e` is a constant string that fixes the host, or an access to a local variable
   * or field whose every definition assigns such a constant.
   */
  private predicate isHostFixingPrefixExpr(Expr e) {
    isHostFixingPrefix(e.getValue())
    or
    exists(Assignable v | v instanceof LocalVariable or v instanceof Field |
      e = v.getAnAccess() and
      forex(AssignableDefinition def | def.getTarget() = v |
        isHostFixingPrefix(def.getSource().getValue())
      )
    )
  }

  /**
   * A string built from a constant prefix that fixes the host, so user input can only
   * influence the path or query of the request.
   */
  private class HostFixingConcatenationBarrier extends Barrier {
    HostFixingConcatenationBarrier() {
      isHostFixingPrefixExpr(this.asExpr().(AddExpr).getLeftOperand())
      or
      isHostFixingPrefix(this.asExpr().(InterpolatedStringExpr).getText(0).getValue())
      or
      exists(FormatCall fc |
        this.asExpr() = fc and
        isHostFixingPrefix(fc.getFormatExpr().getValue().regexpCapture("^([^{}]*)(?:\\{.*)?$", 1))
      )
    }
  }

  /** Holds if `e` is locally tainted by an active threat-model source. */
  private predicate isLocallyThreatModelTainted(Expr e) {
    exists(ActiveThreatModelSource source |
      TaintTracking::localExprTaint(source.asExpr(), e)
      or
      TaintTracking::localExprTaint(source.asParameter().getAnAccess(), e)
    )
  }

  /**
   * Holds if `e` may be attacker controlled: it is locally tainted by an active threat-model
   * source, or it is derived from a parameter of the enclosing callable, whose arguments
   * may themselves be attacker controlled. Values that do not satisfy this predicate, such
   * as constants, fields or locally constructed values, are trusted by the guards below.
   */
  private predicate mayBeUntrusted(Expr e) {
    isLocallyThreatModelTainted(e)
    or
    exists(Parameter p | TaintTracking::localExprTaint(p.getAnAccess(), e))
  }

  /**
   * A method call which checks the tainted uri against a trusted base with `Uri.IsBaseOf`
   * is assumed to be a guard for Server Side Request Forgery(SSRF) Vulnerabilities.
   * The base itself must be trusted (see `mayBeUntrusted`), so `target.IsBaseOf(target)` is not a guard.
   */
  private predicate baseUriGuard(Guard g, Expr e, GuardValue v) {
    exists(MethodCall mc | mc = g |
      mc.getTarget().hasFullyQualifiedName("System", "Uri", "IsBaseOf") and
      e = [mc.getArgument(0), mc.getQualifier()] and
      not mayBeUntrusted(mc.getQualifier()) and
      v.asBooleanValue() = true
    )
  }

  /**
   * A method call which checks if the url starts with a constant prefix that fixes the
   * host is assumed to be a guard for Server Side Request Forgery(SSRF) Vulnerabilities.
   * A scheme-only check such as `url.StartsWith("https://")` is not a guard.
   */
  private predicate stringStartsWithGuard(Guard g, Expr e, GuardValue v) {
    exists(MethodCall mc | mc = g |
      mc.getTarget().hasFullyQualifiedName("System", "String", "StartsWith") and
      isHostFixingPrefixExpr(mc.getArgument(0)) and
      e = mc.getQualifier() and
      v.asBooleanValue() = true
    )
  }

  /**
   * Holds if `arg` is an equality or ordering comparer other than one of the built-in
   * `System.StringComparer` comparers, so it may not compare urls by their full value.
   */
  private predicate isCustomComparer(Expr arg) {
    exists(ValueOrRefType t | t = arg.getType().(ValueOrRefType).getABaseType*() |
      t.getUnboundDeclaration()
          .hasFullyQualifiedName("System.Collections.Generic",
            ["IEqualityComparer`1", "IComparer`1"])
      or
      t.hasFullyQualifiedName("System.Collections", ["IEqualityComparer", "IComparer"])
    ) and
    not arg.(PropertyAccess)
        .getProperty()
        .getDeclaringType()
        .hasFullyQualifiedName("System", "StringComparer")
  }

  /**
   * Holds if `collection` may have been created, by a constructor or a factory method
   * such as `Enumerable.ToHashSet`, with a custom equality or ordering comparer.
   */
  private predicate mayUseCustomComparer(Expr collection) {
    exists(Call c, Expr origin |
      isCustomComparer(c.getAnArgument()) and
      DataFlow::localExprFlow(origin, collection)
    |
      origin = c
      or
      exists(Assignable v | origin = v.getAnAccess() and c = v.getAnAssignedValue())
    )
  }

  /**
   * Holds if `m` is, or implements, the single-argument `Contains` membership method of
   * `ICollection<T>` or `IReadOnlySet<T>`.
   */
  private predicate isCollectionContains(Method m) {
    exists(Method contains, Method decl |
      contains.hasName("Contains") and
      contains.getNumberOfParameters() = 1 and
      contains
          .getDeclaringType()
          .getUnboundDeclaration()
          .hasFullyQualifiedName("System.Collections.Generic", ["ICollection`1", "IReadOnlySet`1"]) and
      decl = m.getUnboundDeclaration()
    |
      decl = contains.getUnboundDeclaration() or
      decl.getAnUltimateImplementee().getUnboundDeclaration() = contains.getUnboundDeclaration()
    )
  }

  /**
   * A collection membership check of the url against a trusted allowlist, for example
   * `allowed.Contains(url)` where `Contains` implements `ICollection<T>.Contains`, or
   * `Enumerable.Contains(allowed, url)`, is assumed to be a guard for Server Side Request
   * Forgery(SSRF) Vulnerabilities. Arbitrary methods that happen to be named `Contains`,
   * and membership checks that use a custom equality comparer, are not guards.
   */
  private predicate allowListGuard(Guard g, Expr e, GuardValue v) {
    exists(MethodCall mc, Method m, Expr collection | mc = g and m = mc.getTarget() |
      (
        isCollectionContains(m) and
        collection = mc.getQualifier() and
        e = mc.getArgument(0)
        or
        m.hasFullyQualifiedName("System.Linq", "Enumerable", "Contains") and
        mc.getNumberOfArguments() = 2 and
        collection = mc.getArgument(0) and
        e = mc.getArgument(1)
      ) and
      not mayBeUntrusted(collection) and
      not mayUseCustomComparer(collection) and
      v.asBooleanValue() = true
    )
  }

  /**
   * An equality check of the `Host` or `Authority` of the uri against a trusted value,
   * for example `uri.Host == "example.com"`, is assumed to be a guard for Server Side
   * Request Forgery(SSRF) Vulnerabilities.
   */
  private predicate hostComparisonGuard(Guard g, Expr e, GuardValue v) {
    exists(EqualityOperation cmp, PropertyAccess pa | cmp = g |
      pa = cmp.getAnOperand() and
      pa.getProperty().hasFullyQualifiedName("System", "Uri", ["Host", "Authority"]) and
      exists(Expr other |
        other = cmp.getAnOperand() and
        other != pa and
        (
          exists(other.getValue())
          or
          not mayBeUntrusted(other)
        )
      ) and
      e = pa.getQualifier() and
      if cmp instanceof EQExpr then v.asBooleanValue() = true else v.asBooleanValue() = false
    )
  }

  private class GuardBarrier extends Barrier {
    GuardBarrier() {
      this = DataFlow::BarrierGuard<baseUriGuard/3>::getABarrierNode() or
      this = DataFlow::BarrierGuard<stringStartsWithGuard/3>::getABarrierNode() or
      this = DataFlow::BarrierGuard<allowListGuard/3>::getABarrierNode() or
      this = DataFlow::BarrierGuard<hostComparisonGuard/3>::getABarrierNode()
    }
  }

  /**
   * A value of a type that cannot encode a host, such as `bool`, a date or a `Guid`.
   * Numeric and enum values are not barriers, as they can still select a host, for
   * example through the octets of an IP address.
   */
  private class SimpleTypeBarrier extends Barrier {
    SimpleTypeBarrier() {
      exists(Type t |
        t = this.(DataFlow::ExprNode).getType() or
        t = this.(DataFlow::ExprNode).getType().(NullableType).getUnderlyingType()
      |
        t instanceof BoolType or
        t instanceof SystemDateTimeStruct or
        t instanceof SystemDateTimeOffsetStruct
      )
      or
      this instanceof GuidSanitizedExpr
    }
  }
}
