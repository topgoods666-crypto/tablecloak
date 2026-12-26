///|
/// End-to-end demonstration of `tablecloak`:
/// 1. Privacy risk scan & Markdown audit report
/// 2. Multi-table linked anonymization with JSON policy + shared Vault
/// 3. Lossless restoration of both tables and AI-generated prose via Vault JSON
fn main {
  let customers_csv = "customer_id,客户姓名,手机号,email,身份证号,age\n" +
    "C-01,张三,13800138000,zhangsan@example.com,11010519491231002X,28\n" +
    "C-02,李四,13900139000,lisi@example.com,310101200002290015,34\n"
  let orders_csv = "order_id,buyer_phone,product_name,amount,order_date\n" +
    "ORD-1001,13800138000,无线降噪耳机,399.00,2026-12-20\n" +
    "ORD-1002,13900139000,机械键盘,529.00,2026-12-21\n" +
    "ORD-1003,13800138000,Type-C 扩展坞,189.00,2026-12-24\n"
  let policy_json =
    #|{
    #|  "default_strategy": "tokenize",
    #|  "min_confidence": 0.5,
    #|  "exempt_columns": ["customer_id", "order_id", "product_name"],
    #|  "column_rules": [
    #|    { "column": "age", "strategy": "generalize_number:10" },
    #|    { "column": "order_date", "strategy": "generalize_date_month" }
    #|  ]
    #|}
  let run_demo : Result[Unit, @tc.TableCloakError] = Ok(
    {
      let policy = @tc.parse_policy_json(policy_json)
      let audit = @tc.audit_csv(
        customers_csv,
        table_name="customers.csv",
        policy~,
      )
      println("=== 1. Privacy Audit Report ===")
      println(audit.to_markdown())
      let cloaked = @tc.cloak_tables(
        [
          { name: "customers.csv", csv_text: customers_csv, },
          { name: "orders.csv", csv_text: orders_csv, },
        ],
        policy~,
      )
      let c_safe = cloaked.tables.get("customers.csv").unwrap().csv_text
      let o_safe = cloaked.tables.get("orders.csv").unwrap().csv_text
      println("=== 2. Cloaked customers.csv (Safe to share with AI) ===")
      println(c_safe)
      println("=== 3. Cloaked orders.csv (Referential join key preserved) ===")
      println(o_safe)
      let vault_json = cloaked.vault.to_json_string()
      let ai_reply = "Repeat buyer detected: NAME_0001 (PHONE_0001) placed 2 orders totaling 588.00."
      println("=== 4. AI Output -> Restored Locally ===")
      println("Raw AI output:      " + ai_reply)
      println(
        "Restored locally:   " + @tc.restore_text(ai_reply, cloaked.vault),
      )
      let restored_orders = @tc.restore_csv_with_vault_json(o_safe, vault_json)
      println("=== 5. Restored orders.csv (phone column restored) ===")
      println(restored_orders.csv_text)
      println("Vault entries stored: \{cloaked.vault.len()}")
    },
  ) catch {
    err => Err(err)
  }
  match run_demo {
    Ok(_) => ()
    Err(err) => println("Demo failed: \{debug(err)}")
  }
}
