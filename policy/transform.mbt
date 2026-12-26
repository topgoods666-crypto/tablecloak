///|
fn repeat_star(count : Int32) -> String {
  if count <= 0 {
    ""
  } else {
    String::make(count, '*')
  }
}

///|
fn slice_chars(chars : Array[Char], start : Int32, end : Int32) -> String {
  let buf = StringBuilder()
  let mut i = start
  while i < end && i < chars.length() {
    if i >= 0 {
      buf.write_char(chars[i])
    }
    i = i + 1
  }
  buf.to_string()
}

///|
fn mask_keep_edges(
  value : String,
  keep_left : Int32,
  keep_right : Int32,
) -> String {
  let chars = value.to_array()
  let n = chars.length()
  if n == 0 {
    return ""
  }
  if n <= keep_left + keep_right {
    if n == 1 {
      return "*"
    }
    return slice_chars(chars, 0, 1) + repeat_star(n - 1)
  }
  let left = slice_chars(chars, 0, keep_left)
  let right = slice_chars(chars, n - keep_right, n)
  left + repeat_star(n - keep_left - keep_right) + right
}

///|
fn mask_email(value : String) -> String {
  let chars = value.to_array()
  let mut at_idx = -1
  for i = 0; i < chars.length(); i = i + 1 {
    if chars[i] == '@' {
      at_idx = i
      break
    }
  }
  if at_idx <= 0 {
    return mask_keep_edges(value, 1, 1)
  }
  let domain = slice_chars(chars, at_idx, chars.length())
  let visible = if at_idx <= 2 { 1 } else { 2 }
  slice_chars(chars, 0, visible) + "***" + domain
}

///|
fn mask_ipv4(value : String) -> String {
  let parts : Array[String] = []
  for seg in value.split(".") {
    parts.push(seg.to_owned())
  }
  if parts.length() == 4 {
    "\{parts[0]}.\{parts[1]}.*.*"
  } else {
    mask_keep_edges(value, 2, 2)
  }
}

///|
/// Apply a format-preserving partial mask appropriate for the given `PiiKind`.
pub fn partial_mask(value : String, kind : @detector.PiiKind) -> String {
  let trimmed = value.trim().to_owned()
  if trimmed.is_empty() {
    return value
  }
  match kind {
    ChinaPhone | IntlPhone => mask_keep_edges(trimmed, 3, 4)
    ChinaIdCard => mask_keep_edges(trimmed, 4, 4)
    BankCard => mask_keep_edges(trimmed, 4, 4)
    Email => mask_email(trimmed)
    Ipv4 => mask_ipv4(trimmed)
    PersonName => {
      let chars = trimmed.to_array()
      if chars.length() <= 1 {
        "*"
      } else if chars.length() == 2 {
        slice_chars(chars, 0, 1) + "*"
      } else {
        slice_chars(chars, 0, 1) + repeat_star(chars.length() - 1)
      }
    }
    Address => mask_keep_edges(trimmed, 6, 0)
    SecretKey => mask_keep_edges(trimmed, 4, 4)
    Custom(_) => mask_keep_edges(trimmed, 2, 2)
  }
}

///|
fn u64_to_hex16(v : UInt64) -> String {
  let hex_digits : Array[Char] = [
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
  ]
  let buf = StringBuilder()
  for shift = 60; shift >= 0; shift = shift - 4 {
    let nibble = ((v >> shift) & 0xFUL).to_int()
    buf.write_char(hex_digits[nibble])
  }
  buf.to_string()
}

///|
/// Compute a deterministic 64-bit salted FNV-1a hash token (`h_<16-hex>`).
/// Deterministic across all MoonBit compilation targets (Wasm, JS, Native).
pub fn salted_hash(value : String, salt : String) -> String {
  let mut hash : UInt64 = 14695981039346656037UL
  let prime : UInt64 = 1099511628211UL
  let combined = salt + "\u{0000}" + value
  for ch in combined.to_array() {
    let cp = ch.to_int().to_uint64()
    hash = hash ^ (cp & 0xFFUL)
    hash = hash * prime
    if cp > 0xFFUL {
      hash = hash ^ ((cp >> 8) & 0xFFUL)
      hash = hash * prime
      hash = hash ^ ((cp >> 16) & 0xFFUL)
      hash = hash * prime
    }
  }
  "h_" + u64_to_hex16(hash)
}

///|
/// Generalize a numeric string into a closed-open bucket `[low, high]` of width `step`.
/// Non-numeric inputs are returned unchanged.
pub fn generalize_number(value : String, step : Int32) -> String {
  if step <= 0 {
    return value
  }
  let trimmed = value.trim().to_owned()
  if trimmed.is_empty() {
    return value
  }
  let parsed : Double? = Some(@string.parse_double(trimmed)) catch { _ => None }
  match parsed {
    None => value
    Some(num) => {
      let floored = num.to_int()
      let bucket_idx = if floored >= 0 {
        floored / step
      } else {
        (floored - step + 1) / step
      }
      let low = bucket_idx * step
      let high = low + step - 1
      "\{low}-\{high}"
    }
  }
}

///|
fn extract_date_parts(value : String) -> (String, String)? {
  let trimmed = value.trim().to_owned()
  let chars = trimmed.to_array()
  if chars.length() < 7 {
    return None
  }
  let sep = chars[4]
  if sep != '-' && sep != '/' {
    return None
  }
  for i = 0; i < 4; i = i + 1 {
    if chars[i] < '0' || chars[i] > '9' {
      return None
    }
  }
  let year = slice_chars(chars, 0, 4)
  let mut m_end = 5
  while m_end < chars.length() &&
        m_end < 7 &&
        chars[m_end] >= '0' &&
        chars[m_end] <= '9' {
    m_end = m_end + 1
  }
  if m_end == 5 {
    return None
  }
  let raw_month = slice_chars(chars, 5, m_end)
  let month = if raw_month.length() == 1 { "0" + raw_month } else { raw_month }
  Some((year, month))
}

///|
/// Generalize an ISO/slash date string (`YYYY-MM-DD` or `YYYY/M/D`) to `YYYY`.
pub fn generalize_date_year(value : String) -> String {
  match extract_date_parts(value) {
    Some((year, _)) => year
    None => value
  }
}

///|
/// Generalize an ISO/slash date string (`YYYY-MM-DD` or `YYYY/M/D`) to `YYYY-MM`.
pub fn generalize_date_month(value : String) -> String {
  match extract_date_parts(value) {
    Some((year, month)) => "\{year}-\{month}"
    None => value
  }
}

///|
/// Apply a stateless masking strategy to a cell value.
/// Note: `MaskStrategy::Tokenize` requires a stateful Vault and returns `value` unchanged here.
pub fn apply_stateless(
  value : String,
  kind : @detector.PiiKind,
  strategy : MaskStrategy,
) -> String {
  match strategy {
    Keep | Tokenize => value
    PartialMask => partial_mask(value, kind)
    Redact(replacement) => replacement
    Hash(salt) => salted_hash(value, salt)
    GeneralizeNumber(step) => generalize_number(value, step)
    GeneralizeDateYear => generalize_date_year(value)
    GeneralizeDateMonth => generalize_date_month(value)
  }
}
