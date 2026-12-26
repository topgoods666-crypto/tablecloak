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

///|
test "cloak_tables preserves cross-table join keys and restores losslessly" {
  let customers = "customer_name,phone,email\n" +
    "张三,13800138000,zs@shop.cn\n" +
    "李四,13900139000,ls@shop.cn\n"
  let orders = "order_id,buyer_phone,sku,amount\n" +
    "O-101,13800138000,SKU-A,120.0\n" +
    "O-102,13900139000,SKU-B,88.5\n" +
    "O-103,13800138000,SKU-C,210.0\n"
  let multi = @tablecloak.cloak_tables([
    { name: "customers.csv", csv_text: customers, },
    { name: "orders.csv", csv_text: orders, },
  ])
  let c_out = multi.tables.get("customers.csv").unwrap()
  let o_out = multi.tables.get("orders.csv").unwrap()
  // Phone token in customers.csv matches buyer_phone token in orders.csv!
  assert_eq(c_out.table.rows[0][1], o_out.table.rows[0][1])
  assert_eq(c_out.table.rows[0][1], o_out.table.rows[2][1])
  assert_eq(c_out.table.rows[1][1], o_out.table.rows[1][1])
  // Restore both tables back to original bytes.
  let restored = @tablecloak.restore_tables(
    [
      { name: "customers.csv", csv_text: c_out.csv_text, },
      { name: "orders.csv", csv_text: o_out.csv_text, },
    ],
    multi.vault,
  )
  assert_eq(restored.tables.get("customers.csv").unwrap().csv_text, customers)
  assert_eq(restored.tables.get("orders.csv").unwrap().csv_text, orders)
}

///|
test "audit_csv produces accurate risk report for sensitive tables" {
  let raw = "sku,buyer_name,phone,bank_card\n" +
    "SKU-1,张三,13800138000,4532015112830366\n"
  let rep = @tablecloak.audit_csv(raw, table_name="settlement.csv")
  assert_eq(rep.overall_risk, @report.RiskLevel::Critical)
  assert_eq(rep.sensitive_column_count, 3)
  assert_true(rep.to_markdown().contains("bank_card"))
}

///|
test "parse_policy_json integrates with cloak_csv and restore_embedded" {
  let cfg =
    #|{
    #|  "default_strategy": "tokenize",
    #|  "exempt_columns": ["order_id"],
    #|  "column_rules": [
    #|    { "column": "amount", "strategy": "generalize_number:100" }
    #|  ]
    #|}
  let pol = @tablecloak.parse_policy_json(cfg)
  let raw = "order_id\t姓名\tphone\tamount\nO1\t赵六\t13600136000\t245\n"
  let cloaked = @tablecloak.cloak_csv(raw, policy=pol)
  assert_eq(cloaked.table.dialect.delimiter, '\t')
  assert_eq(cloaked.table.rows[0][1], "NAME_0001")
  assert_eq(cloaked.table.rows[0][2], "PHONE_0001")
  assert_eq(cloaked.table.rows[0][3], "200-299")
  let ai_table = "segment\tsummary\nVIP\tContact NAME_0001 via PHONE_0001\n"
  let restored = @tablecloak.restore_csv(
    ai_table,
    cloaked.vault,
    restore_embedded=true,
  )
  assert_eq(restored.table.rows[0][1], "Contact 赵六 via 13600136000")
}

///|
test "batch 50-row roundtrip preserves uniqueness and lossless restoration" {
  let buf = StringBuilder()
  buf.write_string("row_id,email,phone,sku\n")
  for i = 0; i < 50; i = i + 1 {
    let suffix = if i < 10 { "0\{i}" } else { "\{i}" }
    let phone = "138001380\{suffix}"
    let email = "user\{i}@example.com"
    buf.write_string("\{i},\{email},\{phone},SKU-\{i % 5}\n")
  }
  let raw = buf.to_string()
  let cloaked = @tablecloak.cloak_csv(raw)
  assert_eq(cloaked.vault.len(), 100)
  assert_eq(cloaked.total_transformed_cells, 100)
  let vault_json = cloaked.vault.to_json_string()
  let restored = @tablecloak.restore_csv_with_vault_json(
    cloaked.csv_text,
    vault_json,
  )
  assert_eq(restored.csv_text, raw)
  assert_eq(restored.restored_cells, 100)
}
