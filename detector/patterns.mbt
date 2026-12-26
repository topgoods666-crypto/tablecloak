///|
fn is_ascii_alpha(ch : Char) -> Bool {
  (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')
}

///|
fn is_ascii_alnum(ch : Char) -> Bool {
  is_ascii_alpha(ch) || is_ascii_digit(ch)
}

///|
fn strip_phone_separators(chars : Array[Char], start : Int32) -> Array[Char]? {
  let digits : Array[Char] = []
  for i = start; i < chars.length(); i = i + 1 {
    let ch = chars[i]
    if is_ascii_digit(ch) {
      digits.push(ch)
    } else if ch == '-' || ch == ' ' || ch == '(' || ch == ')' {
      continue
    } else {
      return None
    }
  }
  Some(digits)
}

///|
/// Validate a Mainland China mobile phone number (`1[3-9]xxxxxxxxx`),
/// supporting optional `+86` / `86` prefix and space/hyphen separators.
pub fn is_valid_china_phone(value : String) -> Bool {
  let trimmed = value.trim().to_owned()
  let chars = trimmed.to_array()
  if chars.length() < 11 {
    return false
  }
  let mut start = 0
  if chars[0] == '+' {
    if chars.length() < 13 || chars[1] != '8' || chars[2] != '6' {
      return false
    }
    start = 3
  }
  match strip_phone_separators(chars, start) {
    None => false
    Some(digits) => {
      let d = if start == 0 &&
        digits.length() == 13 &&
        digits[0] == '8' &&
        digits[1] == '6' {
        let sliced : Array[Char] = []
        for i = 2; i < digits.length(); i = i + 1 {
          sliced.push(digits[i])
        }
        sliced
      } else {
        digits
      }
      d.length() == 11 && d[0] == '1' && d[1] >= '3' && d[1] <= '9'
    }
  }
}

///|
/// Validate an international E.164-style phone number starting with `+`
/// (8 to 15 digits total, excluding Mainland China mobile numbers handled separately).
pub fn is_valid_intl_phone(value : String) -> Bool {
  let trimmed = value.trim().to_owned()
  let chars = trimmed.to_array()
  if chars.length() < 8 || chars[0] != '+' {
    return false
  }
  if is_valid_china_phone(trimmed) {
    return false
  }
  match strip_phone_separators(chars, 1) {
    None => false
    Some(digits) =>
      digits.length() >= 8 && digits.length() <= 15 && digits[0] != '0'
  }
}

///|
/// Validate an email address (`local@domain.tld`).
pub fn is_valid_email(value : String) -> Bool {
  let trimmed = value.trim().to_owned()
  let chars = trimmed.to_array()
  let n = chars.length()
  if n < 5 || n > 254 {
    return false
  }
  let mut at_idx = -1
  for i = 0; i < n; i = i + 1 {
    if chars[i] == '@' {
      if at_idx != -1 {
        return false
      }
      at_idx = i
    }
  }
  if at_idx <= 0 || at_idx >= n - 3 {
    return false
  }
  // Validate local part
  if chars[0] == '.' || chars[at_idx - 1] == '.' {
    return false
  }
  let mut prev_dot = false
  for i = 0; i < at_idx; i = i + 1 {
    let ch = chars[i]
    let ok = is_ascii_alnum(ch) ||
      ch == '.' ||
      ch == '_' ||
      ch == '%' ||
      ch == '+' ||
      ch == '-'
    if !ok {
      return false
    }
    if ch == '.' && prev_dot {
      return false
    }
    prev_dot = ch == '.'
  }
  // Validate domain part
  let domain_start = at_idx + 1
  if chars[domain_start] == '.' || chars[n - 1] == '.' {
    return false
  }
  let mut dot_count = 0
  let mut label_len = 0
  let mut last_dot = domain_start - 1
  for i = domain_start; i < n; i = i + 1 {
    let ch = chars[i]
    if ch == '.' {
      if label_len == 0 || chars[i - 1] == '-' {
        return false
      }
      dot_count = dot_count + 1
      label_len = 0
      last_dot = i
    } else if is_ascii_alnum(ch) || ch == '-' {
      if label_len == 0 && ch == '-' {
        return false
      }
      label_len = label_len + 1
    } else {
      return false
    }
  }
  if dot_count == 0 || label_len < 2 || chars[n - 1] == '-' {
    return false
  }
  // Top-level domain must be alphabetic.
  for i = last_dot + 1; i < n; i = i + 1 {
    if !is_ascii_alpha(chars[i]) {
      return false
    }
  }
  true
}

///|
/// Validate a dotted-quad IPv4 address (`0.0.0.0` to `255.255.255.255`).
pub fn is_valid_ipv4(value : String) -> Bool {
  let trimmed = value.trim().to_owned()
  let chars = trimmed.to_array()
  if chars.length() < 7 || chars.length() > 15 {
    return false
  }
  let mut octets = 0
  let mut idx = 0
  while idx < chars.length() {
    let seg_start = idx
    let mut num = 0
    while idx < chars.length() && chars[idx] != '.' {
      if !is_ascii_digit(chars[idx]) {
        return false
      }
      num = num * 10 + digit_value(chars[idx])
      idx = idx + 1
      if idx - seg_start > 3 {
        return false
      }
    }
    let seg_len = idx - seg_start
    if seg_len == 0 || (seg_len > 1 && chars[seg_start] == '0') || num > 255 {
      return false
    }
    octets = octets + 1
    if idx < chars.length() {
      if chars[idx] != '.' {
        return false
      }
      idx = idx + 1
      if idx == chars.length() {
        return false
      }
    }
  }
  octets == 4
}

///|
fn is_base64url_char(ch : Char) -> Bool {
  is_ascii_alnum(ch) || ch == '-' || ch == '_' || ch == '='
}

///|
/// Detect common API keys, access tokens, and JWT credentials.
pub fn is_secret_key(value : String) -> Bool {
  let trimmed = value.trim().to_owned()
  let len = trimmed.length()
  if len < 16 {
    return false
  }
  let chars = trimmed.to_array()
  for ch in chars {
    if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' {
      return false
    }
  }
  // Known API key / token prefixes.
  let prefixes : Array[String] = [
    "sk-", "sk_live_", "sk_test_", "ghp_", "gho_", "github_pat_", "AKIA", "AIza",
    "xoxb-", "xoxp-",
  ]
  for p in prefixes {
    if trimmed.has_prefix(p) && len >= p.length() + 12 {
      return true
    }
  }
  // JWT pattern: eyJ<header>.eyJ<payload>.<signature>
  if trimmed.has_prefix("eyJ") {
    let mut dots = 0
    let mut all_b64 = true
    for ch in chars {
      if ch == '.' {
        dots = dots + 1
      } else if !is_base64url_char(ch) {
        all_b64 = false
        break
      }
    }
    if dots == 2 && all_b64 && len >= 30 {
      return true
    }
  }
  false
}

///|
/// Classify a single cell string into its highest-confidence `PiiKind`, if any.
pub fn detect_cell(value : String) -> CellDetection? {
  let trimmed = value.trim().to_owned()
  if trimmed.is_empty() {
    return None
  }
  if is_secret_key(trimmed) {
    return Some({ kind: PiiKind::SecretKey, confidence: 0.99, })
  }
  if is_valid_china_id(trimmed) {
    return Some({ kind: PiiKind::ChinaIdCard, confidence: 0.99, })
  }
  if is_valid_email(trimmed) {
    return Some({ kind: PiiKind::Email, confidence: 0.98, })
  }
  if is_valid_china_phone(trimmed) {
    return Some({ kind: PiiKind::ChinaPhone, confidence: 0.95, })
  }
  if is_valid_bank_card(trimmed) {
    return Some({ kind: PiiKind::BankCard, confidence: 0.96, })
  }
  if is_valid_intl_phone(trimmed) {
    return Some({ kind: PiiKind::IntlPhone, confidence: 0.9, })
  }
  if is_valid_ipv4(trimmed) {
    return Some({ kind: PiiKind::Ipv4, confidence: 0.92, })
  }
  None
}
