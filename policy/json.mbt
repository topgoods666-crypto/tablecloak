///|
/// Errors raised when parsing a JSON policy definition.
#derive(Eq, Debug)
pub(all) suberror PolicyError {
  InvalidJson(String)
  InvalidField(String)
  UnknownStrategy(String)
}

///|
/// Parse a strategy descriptor string into a `MaskStrategy`.
/// Supported formats: `keep`, `tokenize`, `partial_mask`, `redact`, `redact:<label>`,
/// `hash:<salt>`, `generalize_number:<step>`, `generalize_date_year`, `generalize_date_month`.
pub fn parse_strategy(spec : String) -> MaskStrategy raise PolicyError {
  let trimmed = spec.trim().to_owned()
  let lower = trimmed.to_lower()
  if lower == "keep" {
    return MaskStrategy::Keep
  }
  if lower == "tokenize" {
    return MaskStrategy::Tokenize
  }
  if lower == "partial_mask" || lower == "mask" {
    return MaskStrategy::PartialMask
  }
  if lower == "redact" {
    return MaskStrategy::Redact("[REDACTED]")
  }
  if lower.has_prefix("redact:") {
    let label = trimmed.unsafe_substring(start=7, end=trimmed.length())
    return MaskStrategy::Redact(label)
  }
  if lower == "hash" {
    return MaskStrategy::Hash("tablecloak-default-salt")
  }
  if lower.has_prefix("hash:") {
    let salt = trimmed.unsafe_substring(start=5, end=trimmed.length())
    return MaskStrategy::Hash(salt)
  }
  if lower.has_prefix("generalize_number:") {
    let arg = trimmed.unsafe_substring(start=18, end=trimmed.length())
    let step = @string.parse_int(arg) catch {
      _ => raise PolicyError::InvalidField("generalize_number step: " + arg)
    }
    if step <= 0 {
      raise PolicyError::InvalidField("generalize_number step must be > 0")
    }
    return MaskStrategy::GeneralizeNumber(step)
  }
  if lower == "generalize_date_year" || lower == "date_year" {
    return MaskStrategy::GeneralizeDateYear
  }
  if lower == "generalize_date_month" || lower == "date_month" {
    return MaskStrategy::GeneralizeDateMonth
  }
  raise PolicyError::UnknownStrategy(spec)
}

///|
/// Parse a `CloakPolicy` from a JSON configuration string.
pub fn CloakPolicy::from_json_string(
  raw : String,
) -> CloakPolicy raise PolicyError {
  let parsed = @json.parse(raw) catch {
    err => raise PolicyError::InvalidJson(err.to_string())
  }
  let root = match parsed {
    Json::Object(m) => m
    _ => raise PolicyError::InvalidField("root must be a JSON object")
  }
  let mut pol = CloakPolicy::default()
  match root.get("default_strategy") {
    Some(Json::String(s)) =>
      pol = { ..pol, default_strategy: parse_strategy(s), }
    Some(_) => raise PolicyError::InvalidField("default_strategy")
    None => ()
  }
  match root.get("min_confidence") {
    Some(Json::Number(n, ..)) => pol = { ..pol, min_confidence: n, }
    Some(_) => raise PolicyError::InvalidField("min_confidence")
    None => ()
  }
  match root.get("preserve_empty") {
    Some(Json::True) => pol = { ..pol, preserve_empty: true, }
    Some(Json::False) => pol = { ..pol, preserve_empty: false, }
    Some(_) => raise PolicyError::InvalidField("preserve_empty")
    None => ()
  }
  match root.get("exempt_columns") {
    Some(Json::Array(arr)) =>
      for item in arr {
        match item {
          Json::String(col) => pol = pol.with_exempt(col)
          _ => raise PolicyError::InvalidField("exempt_columns[]")
        }
      }
    Some(_) => raise PolicyError::InvalidField("exempt_columns")
    None => ()
  }
  match root.get("kind_strategies") {
    Some(Json::Object(map)) =>
      for k, v in map {
        match v {
          Json::String(spec) => {
            let kind = @detector.PiiKind::from_name(k)
            pol = pol.with_kind_strategy(kind, parse_strategy(spec))
          }
          _ => raise PolicyError::InvalidField("kind_strategies." + k)
        }
      }
    Some(_) => raise PolicyError::InvalidField("kind_strategies")
    None => ()
  }
  match root.get("column_rules") {
    Some(Json::Array(arr)) =>
      for item in arr {
        let rule_obj = match item {
          Json::Object(m) => m
          _ => raise PolicyError::InvalidField("column_rules[]")
        }
        let col = match rule_obj.get("column") {
          Some(Json::String(s)) => s
          _ => raise PolicyError::InvalidField("column_rules[].column")
        }
        let strat_spec = match rule_obj.get("strategy") {
          Some(Json::String(s)) => s
          _ => raise PolicyError::InvalidField("column_rules[].strategy")
        }
        let kind_override = match rule_obj.get("kind") {
          Some(Json::String(k)) => Some(@detector.PiiKind::from_name(k))
          Some(Json::Null) | None => None
          Some(_) => raise PolicyError::InvalidField("column_rules[].kind")
        }
        pol = pol.with_column_rule(
          col,
          parse_strategy(strat_spec),
          kind_override~,
        )
      }
    Some(_) => raise PolicyError::InvalidField("column_rules")
    None => ()
  }
  pol
}
