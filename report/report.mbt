///|
/// Risk tier assigned to a detected sensitive column or overall table.
#derive(Eq, Debug)
pub(all) enum RiskLevel {
  None
  Low
  Medium
  High
  Critical
}

///|
/// Numeric rank for comparing risk levels (`None = 0` .. `Critical = 4`).
pub fn RiskLevel::rank(self : RiskLevel) -> Int32 {
  match self {
    None => 0
    Low => 1
    Medium => 2
    High => 3
    Critical => 4
  }
}

///|
/// Human-readable uppercase label for reports.
pub fn RiskLevel::label(self : RiskLevel) -> String {
  match self {
    None => "NONE"
    Low => "LOW"
    Medium => "MEDIUM"
    High => "HIGH"
    Critical => "CRITICAL"
  }
}

///|
/// Classify a detected `PiiKind` into a privacy risk tier.
pub fn classify_risk(kind : @detector.PiiKind?) -> RiskLevel {
  match kind {
    Option::None => RiskLevel::None
    Some(k) =>
      match k {
        @detector.PiiKind::ChinaIdCard
        | @detector.PiiKind::BankCard
        | @detector.PiiKind::SecretKey => RiskLevel::Critical
        @detector.PiiKind::ChinaPhone
        | @detector.PiiKind::IntlPhone
        | @detector.PiiKind::Email
        | @detector.PiiKind::Address => RiskLevel::High
        @detector.PiiKind::PersonName | @detector.PiiKind::Ipv4 =>
          RiskLevel::Medium
        @detector.PiiKind::Custom(_) => RiskLevel::Low
      }
  }
}

///|
fn strategy_label(strategy : @policy.MaskStrategy) -> String {
  match strategy {
    @policy.MaskStrategy::Keep => "keep"
    @policy.MaskStrategy::Tokenize => "tokenize"
    @policy.MaskStrategy::PartialMask => "partial_mask"
    @policy.MaskStrategy::Redact(label) => "redact(\{label})"
    @policy.MaskStrategy::Hash(_) => "hash"
    @policy.MaskStrategy::GeneralizeNumber(step) => "generalize_number(\{step})"
    @policy.MaskStrategy::GeneralizeDateYear => "generalize_date_year"
    @policy.MaskStrategy::GeneralizeDateMonth => "generalize_date_month"
  }
}

///|
/// Privacy audit entry for a single column.
#derive(Eq, Debug)
pub(all) struct ColumnAudit {
  col_index : Int32
  header : String
  detected_kind : @detector.PiiKind?
  confidence : Double
  matched_count : Int32
  non_empty_count : Int32
  risk : RiskLevel
  planned_strategy : @policy.MaskStrategy
}

///|
/// Complete privacy risk audit report for a scanned table.
#derive(Eq, Debug)
pub(all) struct AuditReport {
  table_name : String
  row_count : Int32
  col_count : Int32
  overall_risk : RiskLevel
  sensitive_column_count : Int32
  columns : Array[ColumnAudit]
}

///|
/// Construct an `AuditReport` from scanned column profiles and an active `CloakPolicy`.
pub fn build_audit_report(
  table_name : String,
  row_count : Int32,
  profiles : Array[@detector.ColumnProfile],
  policy~ : @policy.CloakPolicy = @policy.CloakPolicy::default(),
) -> AuditReport {
  let audits : Array[ColumnAudit] = []
  let mut max_risk = RiskLevel::None
  let mut sensitive_cols = 0
  for p in profiles {
    let (planned_strategy, effective_kind) = policy.resolve(
      p.header,
      p.inferred_kind,
    )
    let risk = classify_risk(p.inferred_kind)
    if p.inferred_kind is Some(_) {
      sensitive_cols = sensitive_cols + 1
    }
    if risk.rank() > max_risk.rank() {
      max_risk = risk
    }
    audits.push({
      col_index: p.col_index,
      header: p.header,
      detected_kind: effective_kind,
      confidence: p.confidence,
      matched_count: p.matched_count,
      non_empty_count: p.non_empty_count,
      risk,
      planned_strategy,
    })
  }
  {
    table_name,
    row_count,
    col_count: profiles.length(),
    overall_risk: max_risk,
    sensitive_column_count: sensitive_cols,
    columns: audits,
  }
}

///|
fn format_percent(conf : Double) -> String {
  let pct = (conf * 100.0 + 0.5).to_int()
  "\{pct}%"
}

///|
/// Render the audit report as a clean Markdown summary table.
pub fn AuditReport::to_markdown(self : AuditReport) -> String {
  let buf = StringBuilder()
  buf.write_string("# Privacy Audit Report: \{self.table_name}\n\n")
  buf.write_string("- **Rows**: \{self.row_count}\n")
  buf.write_string("- **Columns**: \{self.col_count}\n")
  buf.write_string("- **Sensitive Columns**: \{self.sensitive_column_count}\n")
  buf.write_string("- **Overall Risk**: `\{self.overall_risk.label()}`\n\n")
  buf.write_string(
    "| # | Column | Detected PII | Confidence | Matched / Non-Empty | Risk | Planned Action |\n",
  )
  buf.write_string("| :--- | :--- | :--- | :--- | :--- | :--- | :--- |\n")
  for col in self.columns {
    let kind_str = match col.detected_kind {
      Some(k) => k.canonical_name()
      Option::None => "-"
    }
    buf.write_string(
      "| \{col.col_index} | \{col.header} | \{kind_str} | \{format_percent(col.confidence)} | \{col.matched_count}/\{col.non_empty_count} | \{col.risk.label()} | `\{strategy_label(col.planned_strategy)}` |\n",
    )
  }
  buf.to_string()
}

///|
/// Serialize the audit report into a `Json` value for CI/CD integration.
pub fn AuditReport::to_json_value(self : AuditReport) -> Json {
  let cols : Array[Json] = []
  for col in self.columns {
    let obj : Map[String, Json] = Map([])
    obj["col_index"] = Json::number(col.col_index.to_double())
    obj["header"] = Json::string(col.header)
    obj["detected_kind"] = match col.detected_kind {
      Some(k) => Json::string(k.canonical_name())
      Option::None => Json::null()
    }
    obj["confidence"] = Json::number(col.confidence)
    obj["matched_count"] = Json::number(col.matched_count.to_double())
    obj["non_empty_count"] = Json::number(col.non_empty_count.to_double())
    obj["risk"] = Json::string(col.risk.label())
    obj["planned_strategy"] = Json::string(strategy_label(col.planned_strategy))
    cols.push(Json::object(obj))
  }
  let root : Map[String, Json] = Map([])
  root["table_name"] = Json::string(self.table_name)
  root["row_count"] = Json::number(self.row_count.to_double())
  root["col_count"] = Json::number(self.col_count.to_double())
  root["overall_risk"] = Json::string(self.overall_risk.label())
  root["sensitive_column_count"] = Json::number(
    self.sensitive_column_count.to_double(),
  )
  root["columns"] = Json::array(cols)
  Json::object(root)
}

///|
/// Serialize the audit report as a formatted JSON string.
pub fn AuditReport::to_json_string(
  self : AuditReport,
  indent~ : Int32 = 2,
) -> String {
  self.to_json_value().stringify(indent~)
}
