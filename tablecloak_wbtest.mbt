///|
test "preserve_empty skips blank cells during tokenization" {
  let raw = "name,phone\nAlice,13800138000\nBob,\n"
  let out = cloak_csv(raw)
  assert_eq(out.table.rows[1][1], "")
  assert_eq(out.vault.len(), 3)
}
