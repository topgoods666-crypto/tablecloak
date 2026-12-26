///|
/// A named CSV/TSV payload used for multi-table linked anonymization.
#derive(Eq, Debug)
pub(all) struct NamedCsv {
  name : String
  csv_text : String
}

///|
/// Result of cloaking multiple related tables with a single shared `Vault`.
pub struct MultiTableCloakOutput {
  tables : Map[String, CloakOutput]
  order : Array[String]
  vault : @vault.Vault
  total_transformed_cells : Int32
}

///|
/// Result of restoring multiple cloaked tables using a shared `Vault`.
pub struct MultiTableRestoreOutput {
  tables : Map[String, RestoreOutput]
  order : Array[String]
  total_restored_cells : Int32
}

///|
/// Parse a JSON policy string into a `CloakPolicy`, mapping errors into `TableCloakError`.
pub fn parse_policy_json(
  raw : String,
) -> @policy.CloakPolicy raise TableCloakError {
  @policy.CloakPolicy::from_json_string(raw) catch {
    err => raise TableCloakError::Policy(err)
  }
}

///|
/// Anonymize multiple related tables (for example `customers.csv` and `orders.csv`)
/// using a single shared `Vault` so foreign-key columns remain referentially consistent.
pub fn cloak_tables(
  inputs : Array[NamedCsv],
  policy~ : @policy.CloakPolicy = @policy.CloakPolicy::default(),
  vault~ : @vault.Vault = @vault.Vault::new(),
  has_header~ : Bool = true,
) -> MultiTableCloakOutput raise TableCloakError {
  let results : Map[String, CloakOutput] = Map([])
  let order : Array[String] = []
  let mut total = 0
  for item in inputs {
    let out = cloak_csv(item.csv_text, policy~, vault~, has_header~)
    results[item.name] = out
    order.push(item.name)
    total = total + out.total_transformed_cells
  }
  { tables: results, order, vault, total_transformed_cells: total, }
}

///|
/// Restore multiple cloaked tables back to their original values using the shared `Vault`.
pub fn restore_tables(
  inputs : Array[NamedCsv],
  vault : @vault.Vault,
  has_header~ : Bool = true,
  restore_embedded~ : Bool = false,
) -> MultiTableRestoreOutput raise TableCloakError {
  let results : Map[String, RestoreOutput] = Map([])
  let order : Array[String] = []
  let mut total = 0
  for item in inputs {
    let out = restore_csv(item.csv_text, vault, has_header~, restore_embedded~)
    results[item.name] = out
    order.push(item.name)
    total = total + out.restored_cells
  }
  { tables: results, order, total_restored_cells: total, }
}
