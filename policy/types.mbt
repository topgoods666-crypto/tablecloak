///|
/// Strategy determining how sensitive cells in a column are transformed.
#derive(Eq, Debug)
pub(all) enum MaskStrategy {
  Keep
  Tokenize
  PartialMask
  Redact(String)
  Hash(String)
  GeneralizeNumber(Int32)
  GeneralizeDateYear
  GeneralizeDateMonth
}

///|
/// Explicit override targeting a specific column by header name.
#derive(Eq, Debug)
pub(all) struct ColumnRule {
  column : String
  strategy : MaskStrategy
  kind_override : @detector.PiiKind?
}

///|
/// Full policy controlling automatic and explicit column anonymization.
#derive(Eq, Debug)
pub(all) struct CloakPolicy {
  default_strategy : MaskStrategy
  min_confidence : Double
  preserve_empty : Bool
  exempt_columns : Array[String]
  column_rules : Array[ColumnRule]
  kind_strategies : Map[@detector.PiiKind, MaskStrategy]
}

///|
/// Create a sensible default policy using reversible `Tokenize` for all detected PII columns.
pub fn CloakPolicy::default() -> CloakPolicy {
  {
    default_strategy: MaskStrategy::Tokenize,
    min_confidence: 0.5,
    preserve_empty: true,
    exempt_columns: [],
    column_rules: [],
    kind_strategies: Map([]),
  }
}

///|
/// Create a policy whose default strategy is non-reversible `PartialMask`.
pub fn CloakPolicy::partial_mask_default() -> CloakPolicy {
  { ..CloakPolicy::default(), default_strategy: MaskStrategy::PartialMask, }
}

///|
/// Return a new policy with an additional exempt (allowlisted) column header.
pub fn CloakPolicy::with_exempt(
  self : CloakPolicy,
  column : String,
) -> CloakPolicy {
  let next : Array[String] = []
  for c in self.exempt_columns {
    next.push(c)
  }
  next.push(column)
  { ..self, exempt_columns: next, }
}

///|
/// Return a new policy with an explicit per-column override rule.
pub fn CloakPolicy::with_column_rule(
  self : CloakPolicy,
  column : String,
  strategy : MaskStrategy,
  kind_override~ : @detector.PiiKind? = None,
) -> CloakPolicy {
  let next : Array[ColumnRule] = []
  for r in self.column_rules {
    if r.column != column {
      next.push(r)
    }
  }
  next.push({ column, strategy, kind_override, })
  { ..self, column_rules: next, }
}

///|
/// Return a new policy assigning a specific strategy to a detected `PiiKind`.
pub fn CloakPolicy::with_kind_strategy(
  self : CloakPolicy,
  kind : @detector.PiiKind,
  strategy : MaskStrategy,
) -> CloakPolicy {
  let next : Map[@detector.PiiKind, MaskStrategy] = Map([])
  for k, v in self.kind_strategies {
    next[k] = v
  }
  next[kind] = strategy
  { ..self, kind_strategies: next, }
}

///|
/// Check whether a column header is explicitly exempted from anonymization.
pub fn CloakPolicy::is_exempt(self : CloakPolicy, header : String) -> Bool {
  for ex in self.exempt_columns {
    if ex == header {
      return true
    }
  }
  false
}

///|
/// Find an explicit `ColumnRule` matching the given column header, if present.
pub fn CloakPolicy::find_column_rule(
  self : CloakPolicy,
  header : String,
) -> ColumnRule? {
  for rule in self.column_rules {
    if rule.column == header {
      return Some(rule)
    }
  }
  None
}

///|
/// Resolve the effective `(MaskStrategy, PiiKind?)` for a column given its detected profile.
pub fn CloakPolicy::resolve(
  self : CloakPolicy,
  header : String,
  inferred_kind : @detector.PiiKind?,
) -> (MaskStrategy, @detector.PiiKind?) {
  if self.is_exempt(header) {
    return (MaskStrategy::Keep, None)
  }
  match self.find_column_rule(header) {
    Some(rule) => {
      let effective_kind = match rule.kind_override {
        Some(k) => Some(k)
        None =>
          match inferred_kind {
            Some(k) => Some(k)
            None => Some(@detector.PiiKind::Custom(header))
          }
      }
      (rule.strategy, effective_kind)
    }
    None =>
      match inferred_kind {
        None => (MaskStrategy::Keep, None)
        Some(kind) => {
          let strat = self.kind_strategies
            .get(kind)
            .unwrap_or(self.default_strategy)
          (strat, Some(kind))
        }
      }
  }
}
