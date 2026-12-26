///|
/// A single reversible mapping between a synthetic token and its original value.
#derive(Eq, Debug)
pub(all) struct VaultEntry {
  token : String
  original : String
  kind : @detector.PiiKind
}

///|
/// Bidirectional pseudonymization vault ensuring referential consistency
/// across rows and across multiple related tables.
pub struct Vault {
  namespace_prefix : String
  forward : Map[String, String]
  reverse : Map[String, VaultEntry]
  counters : Map[String, Int32]
  ordered_tokens : Array[String]
}

///|
/// Create an empty `Vault`, optionally prefixed with a custom namespace (e.g. `"TC"`).
pub fn Vault::new(namespace_prefix~ : String = "") -> Vault {
  {
    namespace_prefix,
    forward: Map([]),
    reverse: Map([]),
    counters: Map([]),
    ordered_tokens: [],
  }
}

///|
fn forward_key(kind : @detector.PiiKind, original : String) -> String {
  kind.canonical_name() + "\u{0000}" + original
}

///|
fn format_padded_index(n : Int32) -> String {
  let s = n.to_string()
  if s.length() >= 4 {
    s
  } else {
    String::make(4 - s.length(), '0') + s
  }
}

///|
fn sanitize_prefix(prefix : String) -> String {
  let buf = StringBuilder()
  for ch in prefix.to_array() {
    if (ch >= 'A' && ch <= 'Z') ||
      (ch >= '0' && ch <= '9') ||
      (ch >= 'a' && ch <= 'z') ||
      ch == '_' {
      buf.write_char(ch)
    } else {
      buf.write_char('_')
    }
  }
  let res = buf.to_string().to_upper()
  if res.is_empty() {
    "PII"
  } else {
    res
  }
}

///|
/// Tokenize an original value under a given `PiiKind`.
/// Calling `tokenize` repeatedly with the same `(kind, original)` always returns the same token.
pub fn Vault::tokenize(
  self : Vault,
  kind : @detector.PiiKind,
  original : String,
) -> String {
  let key = forward_key(kind, original)
  match self.forward.get(key) {
    Some(existing) => existing
    None => {
      let base_prefix = sanitize_prefix(kind.token_prefix())
      let counter_key = base_prefix
      let mut next_idx = self.counters.get(counter_key).unwrap_or(0) + 1
      let mut token = ""
      while true {
        let candidate = if self.namespace_prefix.is_empty() {
          "\{base_prefix}_\{format_padded_index(next_idx)}"
        } else {
          "\{self.namespace_prefix}_\{base_prefix}_\{format_padded_index(next_idx)}"
        }
        if self.reverse.get(candidate) is None {
          token = candidate
          break
        }
        next_idx = next_idx + 1
      }
      self.counters[counter_key] = next_idx
      self.forward[key] = token
      self.reverse[token] = { token, original, kind, }
      self.ordered_tokens.push(token)
      token
    }
  }
}

///|
/// Look up the original value for an exact token cell.
pub fn Vault::detokenize(self : Vault, token : String) -> String? {
  match self.reverse.get(token) {
    Some(entry) => Some(entry.original)
    None => None
  }
}

///|
/// Replace all known vault tokens occurring anywhere inside free text
/// (useful for restoring AI-generated summaries or analytical reports).
pub fn Vault::detokenize_text(self : Vault, text : String) -> String {
  let mut result = text
  // Iterate in reverse insertion order so longer/later tokens (e.g. _10000) replace cleanly.
  for i = self.ordered_tokens.length() - 1; i >= 0; i = i - 1 {
    let tok = self.ordered_tokens[i]
    match self.reverse.get(tok) {
      Some(entry) =>
        if result.contains(tok) {
          result = result.replace_all(old=tok, new=entry.original)
        }
      None => ()
    }
  }
  result
}

///|
/// Total number of unique sensitive values recorded in this vault.
pub fn Vault::len(self : Vault) -> Int32 {
  self.ordered_tokens.length()
}

///|
/// Return all entries in deterministic creation order.
pub fn Vault::entries(self : Vault) -> Array[VaultEntry] {
  let out : Array[VaultEntry] = []
  for tok in self.ordered_tokens {
    match self.reverse.get(tok) {
      Some(entry) => out.push(entry)
      None => ()
    }
  }
  out
}

///|
/// Look up the full `VaultEntry` for a token.
pub fn Vault::get_entry(self : Vault, token : String) -> VaultEntry? {
  self.reverse.get(token)
}
