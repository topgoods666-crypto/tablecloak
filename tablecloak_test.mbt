///|
test "cloak_csv and restore_csv perform lossless byte-exact roundtrip" {
  let raw = "\u{FEFF}order_id,客户姓名,手机号,email,amount,product_name\r\n" +
    "ORD-001,张三,13800138000,zhangsan@example.com,299.00,蓝牙耳机\r\n" +
    "ORD-002,李四,13900139000,lisi@example.com,599.00,机械键盘\r\n" +
    "ORD-003,张三,13800138000,zhangsan@example.com,199.00,鼠标垫\r\n"
  let cloaked = @tablecloak.cloak_csv(raw)
  // Sensitive values must not appear in cloaked CSV output.
  assert_false(cloaked.csv_text.contains("张三"))
  assert_false(cloaked.csv_text.contains("13800138000"))
  assert_false(cloaked.csv_text.contains("zhangsan@example.com"))
  // Non-PII product names and amounts stay intact for analytics.
  assert_true(cloaked.csv_text.contains("蓝牙耳机"))
  assert_true(cloaked.csv_text.contains("299.00"))
  // Repeat customer (row 0 and row 2) gets the exact same tokens so repeat-purchase stats are preserved.
  assert_eq(cloaked.table.rows[0][1], cloaked.table.rows[2][1])
  assert_eq(cloaked.table.rows[0][2], cloaked.table.rows[2][2])
  assert_not_eq(cloaked.table.rows[0][1], cloaked.table.rows[1][1])
  // Serialize Vault JSON -> reload -> restore must match original CSV byte-for-byte.
  let vault_json = cloaked.vault.to_json_string()
  let restored = @tablecloak.restore_csv_with_vault_json(
    cloaked.csv_text,
    vault_json,
  )
  assert_eq(restored.csv_text, raw)
  assert_eq(restored.restored_cells, 9)
}

///|
test "cloak_csv respects mixed policy strategies and exempt columns" {
  let raw = "id,customer_name,phone,email,age,public_email\n" +
    "1,王五,13700137000,wangwu@test.com,28,support@brand.com\n"
  let pol = @policy.CloakPolicy::default()
    .with_exempt("public_email")
    .with_kind_strategy(
      @detector.PiiKind::Email,
      @policy.MaskStrategy::PartialMask,
    )
    .with_column_rule("age", @policy.MaskStrategy::GeneralizeNumber(10))
  let cloaked = @tablecloak.cloak_csv(raw, policy=pol)
  assert_eq(cloaked.table.rows[0][1], "NAME_0001")
  assert_eq(cloaked.table.rows[0][2], "PHONE_0001")
  assert_eq(cloaked.table.rows[0][3], "wa***@test.com")
  assert_eq(cloaked.table.rows[0][4], "20-29")
  // Exempt column remains untouched.
  assert_eq(cloaked.table.rows[0][5], "support@brand.com")
}
