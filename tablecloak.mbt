///|
/// Unified error type returned by high-level `tablecloak` operations.
#derive(Eq, Debug)
pub(all) suberror TableCloakError {
  Csv(@csv.CsvError)
  Vault(@vault.VaultError)
  Policy(@policy.PolicyError)
}

///|
/// Summary of the action actually executed on one column during cloaking.
#derive(Eq, Debug)
pub(all) struct ColumnAction {
  col_index : Int32
  header : String
  kind : @detector.PiiKind?
  strategy : @policy.MaskStrategy
  transformed_cells : Int32
}

///|
/// Output produced by cloaking a single CSV/TSV table.
pub struct CloakOutput {
  table : @csv.CsvTable
  csv_text : String
  profiles : Array[@detector.ColumnProfile]
  actions : Array[ColumnAction]
  vault : @vault.Vault
  total_transformed_cells : Int32
}

///|
/// Output produced by restoring a cloaked table with a `Vault`.
pub struct RestoreOutput {
  table : @csv.CsvTable
  csv_text : String
  restored_cells : Int32
}

///|
/// Parse and scan a raw CSV/TSV string for PII columns without modifying data.
pub fn scan_csv(
  raw : String,
  min_confidence~ : Double = 0.5,
  has_header~ : Bool = true,
) -> Array[@detector.ColumnProfile] raise TableCloakError {
  let table = @csv.parse_auto(raw, has_header~) catch {
    err => raise TableCloakError::Csv(err)
  }
  @detector.scan_table(table, min_confidence~)
}

///|
/// Anonymize an already-parsed `CsvTable` using the given policy and optional shared `Vault`.
pub fn cloak_table(
  table : @csv.CsvTable,
  policy~ : @policy.CloakPolicy = @policy.CloakPolicy::default(),
  vault~ : @vault.Vault = @vault.Vault::new(),
) -> CloakOutput {
  let profiles = @detector.scan_table(
    table,
    min_confidence=policy.min_confidence,
  )
  let out_table = table.clone()
  let actions : Array[ColumnAction] = []
  let mut total_transformed = 0
  for profile in profiles {
    let col = profile.col_index
    let (strategy, resolved_kind) = policy.resolve(
      profile.header,
      profile.inferred_kind,
    )
    let mut transformed_in_col = 0
    match strategy {
      @policy.MaskStrategy::Keep => ()
      _ => {
        let effective_kind = resolved_kind.unwrap_or(
          @detector.PiiKind::Custom(profile.header),
        )
        for r = 0; r < out_table.rows.length(); r = r + 1 {
          let row = out_table.rows[r]
          if col >= row.length() {
            continue
          }
          let original = row[col]
          if policy.preserve_empty && original.trim().is_empty() {
            continue
          }
          let replaced = match strategy {
            @policy.MaskStrategy::Tokenize =>
              vault.tokenize(effective_kind, original)
            _ => @policy.apply_stateless(original, effective_kind, strategy)
          }
          if replaced != original {
            row[col] = replaced
            transformed_in_col = transformed_in_col + 1
            total_transformed = total_transformed + 1
          }
        }
      }
    }
    actions.push({
      col_index: col,
      header: profile.header,
      kind: resolved_kind,
      strategy,
      transformed_cells: transformed_in_col,
    })
  }
  let csv_text = @csv.serialize(out_table)
  {
    table: out_table,
    csv_text,
    profiles,
    actions,
    vault,
    total_transformed_cells: total_transformed,
  }
}

///|
/// Parse and anonymize a raw CSV/TSV string in a single call.
pub fn cloak_csv(
  raw : String,
  policy~ : @policy.CloakPolicy = @policy.CloakPolicy::default(),
  vault~ : @vault.Vault = @vault.Vault::new(),
  has_header~ : Bool = true,
) -> CloakOutput raise TableCloakError {
  let table = @csv.parse_auto(raw, has_header~) catch {
    err => raise TableCloakError::Csv(err)
  }
  cloak_table(table, policy~, vault~)
}

///|
/// Restore tokenized cells in a `CsvTable` back to their original values using `vault`.
/// When `restore_embedded` is true, tokens embedded inside longer text cells are also restored.
pub fn restore_table(
  table : @csv.CsvTable,
  vault : @vault.Vault,
  restore_embedded~ : Bool = false,
) -> RestoreOutput {
  let out_table = table.clone()
  let mut restored_cells = 0
  for r = 0; r < out_table.rows.length(); r = r + 1 {
    let row = out_table.rows[r]
    for c = 0; c < row.length(); c = c + 1 {
      let cell = row[c]
      match vault.detokenize(cell) {
        Some(original) => {
          row[c] = original
          restored_cells = restored_cells + 1
        }
        None =>
          if restore_embedded {
            let expanded = vault.detokenize_text(cell)
            if expanded != cell {
              row[c] = expanded
              restored_cells = restored_cells + 1
            }
          }
      }
    }
  }
  let csv_text = @csv.serialize(out_table)
  { table: out_table, csv_text, restored_cells, }
}

///|
/// Parse a cloaked CSV/TSV string and restore all tokenized cells using `vault`.
pub fn restore_csv(
  cloaked_raw : String,
  vault : @vault.Vault,
  has_header~ : Bool = true,
  restore_embedded~ : Bool = false,
) -> RestoreOutput raise TableCloakError {
  let table = @csv.parse_auto(cloaked_raw, has_header~) catch {
    err => raise TableCloakError::Csv(err)
  }
  restore_table(table, vault, restore_embedded~)
}

///|
/// Restore a cloaked CSV/TSV string using a serialized Vault JSON string.
pub fn restore_csv_with_vault_json(
  cloaked_raw : String,
  vault_json : String,
  has_header~ : Bool = true,
  restore_embedded~ : Bool = false,
) -> RestoreOutput raise TableCloakError {
  let loaded = @vault.Vault::from_json_string(vault_json) catch {
    err => raise TableCloakError::Vault(err)
  }
  restore_csv(cloaked_raw, loaded, has_header~, restore_embedded~)
}

///|
/// Restore tokens occurring inside arbitrary text (such as an AI-generated report).
pub fn restore_text(text : String, vault : @vault.Vault) -> String {
  vault.detokenize_text(text)
}

///|
/// Scan a CSV/TSV string and build a structured privacy risk audit report.
pub fn audit_csv(
  raw : String,
  table_name~ : String = "input.csv",
  policy~ : @policy.CloakPolicy = @policy.CloakPolicy::default(),
  has_header~ : Bool = true,
) -> @report.AuditReport raise TableCloakError {
  let table = @csv.parse_auto(raw, has_header~) catch {
    err => raise TableCloakError::Csv(err)
  }
  let profiles = @detector.scan_table(
    table,
    min_confidence=policy.min_confidence,
  )
  @report.build_audit_report(table_name, table.row_count(), profiles, policy~)
}
