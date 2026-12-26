///|
/// Errors raised while loading or validating a serialized Vault JSON file.
#derive(Eq, Debug)
pub(all) suberror VaultError {
  InvalidJson(String)
  UnsupportedVersion(Int32)
  MissingField(String)
  InvalidFieldType(String)
  DuplicateToken(String)
}

///|
/// Serialize the vault into a structured `Json` object (schema version 1).
pub fn Vault::to_json_value(self : Vault) -> Json {
  let entry_nodes : Array[Json] = []
  for tok in self.ordered_tokens {
    match self.reverse.get(tok) {
      Some(entry) => {
        let obj : Map[String, Json] = Map([])
        obj["token"] = Json::string(entry.token)
        obj["original"] = Json::string(entry.original)
        obj["kind"] = Json::string(entry.kind.canonical_name())
        entry_nodes.push(Json::object(obj))
      }
      None => ()
    }
  }
  let counter_obj : Map[String, Json] = Map([])
  for k, v in self.counters {
    counter_obj[k] = Json::number(v.to_double())
  }
  let root : Map[String, Json] = Map([])
  root["version"] = Json::number(1.0)
  root["namespace"] = Json::string(self.namespace_prefix)
  root["counters"] = Json::object(counter_obj)
  root["entries"] = Json::array(entry_nodes)
  Json::object(root)
}

///|
/// Serialize the vault into a pretty-printed (or compact) JSON string.
pub fn Vault::to_json_string(self : Vault, indent~ : Int32 = 2) -> String {
  self.to_json_value().stringify(indent~)
}

///|
fn expect_string_field(
  obj : Map[String, Json],
  key : String,
) -> String raise VaultError {
  match obj.get(key) {
    None => raise VaultError::MissingField(key)
    Some(Json::String(s)) => s
    Some(_) => raise VaultError::InvalidFieldType(key)
  }
}

///|
/// Reconstruct a `Vault` from a `Json` value, validating schema version and token uniqueness.
pub fn Vault::from_json_value(value : Json) -> Vault raise VaultError {
  let root = match value {
    Json::Object(map) => map
    _ => raise VaultError::InvalidFieldType("root")
  }
  let version = match root.get("version") {
    None => raise VaultError::MissingField("version")
    Some(Json::Number(n, ..)) => n.to_int()
    Some(_) => raise VaultError::InvalidFieldType("version")
  }
  if version != 1 {
    raise VaultError::UnsupportedVersion(version)
  }
  let namespace_prefix = match root.get("namespace") {
    None => ""
    Some(Json::String(s)) => s
    Some(_) => raise VaultError::InvalidFieldType("namespace")
  }
  let vault = Vault::new(namespace_prefix~)
  match root.get("counters") {
    Some(Json::Object(cmap)) =>
      for k, v in cmap {
        match v {
          Json::Number(n, ..) => vault.counters[k] = n.to_int()
          _ => raise VaultError::InvalidFieldType("counters." + k)
        }
      }
    Some(_) => raise VaultError::InvalidFieldType("counters")
    None => ()
  }
  let entries = match root.get("entries") {
    None => raise VaultError::MissingField("entries")
    Some(Json::Array(arr)) => arr
    Some(_) => raise VaultError::InvalidFieldType("entries")
  }
  for item in entries {
    let obj = match item {
      Json::Object(m) => m
      _ => raise VaultError::InvalidFieldType("entries[]")
    }
    let token = expect_string_field(obj, "token")
    let original = expect_string_field(obj, "original")
    let kind_name = expect_string_field(obj, "kind")
    if vault.reverse.get(token) is Some(_) {
      raise VaultError::DuplicateToken(token)
    }
    let kind = @detector.PiiKind::from_name(kind_name)
    let fkey = forward_key(kind, original)
    vault.forward[fkey] = token
    vault.reverse[token] = { token, original, kind, }
    vault.ordered_tokens.push(token)
    let prefix = sanitize_prefix(kind.token_prefix())
    let prev_counter = vault.counters.get(prefix).unwrap_or(0)
    if prev_counter < 1 {
      vault.counters[prefix] = 1
    }
  }
  vault
}

///|
/// Parse a serialized JSON string back into a `Vault`.
pub fn Vault::from_json_string(raw : String) -> Vault raise VaultError {
  let parsed = @json.parse(raw) catch {
    err => raise VaultError::InvalidJson(err.to_string())
  }
  Vault::from_json_value(parsed)
}
