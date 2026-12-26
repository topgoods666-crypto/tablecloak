///|
/// Categories of Personally Identifiable Information (PII) and sensitive values.
#derive(Eq, Hash, Debug)
pub(all) enum PiiKind {
  ChinaIdCard
  BankCard
  ChinaPhone
  IntlPhone
  Email
  Ipv4
  SecretKey
  PersonName
  Address
  Custom(String)
}

///|
/// Return a stable uppercase token prefix used by the pseudonymization vault.
pub fn PiiKind::token_prefix(self : PiiKind) -> String {
  match self {
    ChinaIdCard => "CNID"
    BankCard => "CARD"
    ChinaPhone => "PHONE"
    IntlPhone => "IPHONE"
    Email => "EMAIL"
    Ipv4 => "IP"
    SecretKey => "SECRET"
    PersonName => "NAME"
    Address => "ADDR"
    Custom(tag) => tag.to_upper()
  }
}

///|
/// Return a canonical machine-readable name for JSON/report output.
pub fn PiiKind::canonical_name(self : PiiKind) -> String {
  match self {
    ChinaIdCard => "china_id_card"
    BankCard => "bank_card"
    ChinaPhone => "china_phone"
    IntlPhone => "intl_phone"
    Email => "email"
    Ipv4 => "ipv4"
    SecretKey => "secret_key"
    PersonName => "person_name"
    Address => "address"
    Custom(tag) => "custom:" + tag
  }
}

///|
/// Parse a canonical name back into a `PiiKind`.
pub fn PiiKind::from_name(name : String) -> PiiKind {
  let lower = name.trim().to_owned().to_lower()
  match lower {
    "china_id_card" | "cnid" | "id_card" => ChinaIdCard
    "bank_card" | "card" | "credit_card" => BankCard
    "china_phone" | "phone" | "mobile" => ChinaPhone
    "intl_phone" | "iphone" => IntlPhone
    "email" | "mail" => Email
    "ipv4" | "ip" => Ipv4
    "secret_key" | "secret" | "api_key" | "token" => SecretKey
    "person_name" | "name" => PersonName
    "address" | "addr" => Address
    _ =>
      if lower.has_prefix("custom:") {
        Custom(lower.unsafe_substring(start=7, end=lower.length()))
      } else {
        Custom(lower)
      }
  }
}

///|
/// Result of classifying a single cell value.
#derive(Eq, Debug)
pub(all) struct CellDetection {
  kind : PiiKind
  confidence : Double
}

///|
/// Summary of inferred PII sensitivity for a single column.
#derive(Eq, Debug)
pub(all) struct ColumnProfile {
  col_index : Int32
  header : String
  inferred_kind : PiiKind?
  header_hint : PiiKind?
  non_empty_count : Int32
  matched_count : Int32
  confidence : Double
  sample_row_indices : Array[Int32]
}
