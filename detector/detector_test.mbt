///|
test "china id validation accepts valid synthetic ids and rejects bad checksums" {
  assert_true(@detector.is_valid_china_id("11010519491231002X"))
  assert_true(@detector.is_valid_china_id("11010519491231002x"))
  assert_true(@detector.is_valid_china_id("310101200002290015"))
  assert_false(@detector.is_valid_china_id("110105194912310021"))
  assert_false(@detector.is_valid_china_id("310101199902290015"))
  assert_false(@detector.is_valid_china_id("99010519491231002X"))
  assert_false(@detector.is_valid_china_id("11010519491231002"))
}

///|
test "bank card luhn validation handles formatting and edge cases" {
  assert_true(@detector.is_valid_bank_card("4532 0151 1283 0366"))
  assert_true(@detector.is_valid_bank_card("6222-0202-0001-2345-670"))
  assert_false(@detector.is_valid_bank_card("4532 0151 1283 0367"))
  assert_false(@detector.is_valid_bank_card("453201511283"))
  assert_false(@detector.is_valid_bank_card("0000000000000000"))
  assert_false(@detector.is_valid_bank_card("4532-ABCD-1283-0366"))
}

///|
test "phone email ipv4 and secret detectors classify accurately" {
  assert_true(@detector.is_valid_china_phone("13800138000"))
  assert_true(@detector.is_valid_china_phone("+86 139-1234-5678"))
  assert_false(@detector.is_valid_china_phone("12800138000"))
  assert_false(@detector.is_valid_china_phone("1380013800"))
  assert_true(@detector.is_valid_intl_phone("+1 (415) 555-2671"))
  assert_true(@detector.is_valid_intl_phone("+62 812-3456-7890"))
  assert_false(@detector.is_valid_intl_phone("+86 13800138000"))
  assert_true(@detector.is_valid_email("alice.chen+shop@example.co.uk"))
  assert_false(@detector.is_valid_email("bad@@example.com"))
  assert_false(@detector.is_valid_email(".leading@example.com"))
  assert_false(@detector.is_valid_email("no-tld@localhost"))
  assert_true(@detector.is_valid_ipv4("192.168.1.10"))
  assert_true(@detector.is_valid_ipv4("0.0.0.0"))
  assert_false(@detector.is_valid_ipv4("256.1.1.1"))
  assert_false(@detector.is_valid_ipv4("192.168.01.1"))
  assert_true(@detector.is_secret_key("sk-test1234567890abcdef"))
  assert_true(@detector.is_secret_key("ghp_1234567890abcdefghij"))
  assert_true(
    @detector.is_secret_key(
      "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.signature1234567890",
    ),
  )
  assert_false(@detector.is_secret_key("normal_product_sku_12345"))
}

///|
test "detect_cell assigns expected PiiKind precedence" {
  assert_true(
    @detector.detect_cell("11010519491231002X")
    is Some({ kind: @detector.PiiKind::ChinaIdCard, .. }),
  )
  assert_true(
    @detector.detect_cell("alice@company.com")
    is Some({ kind: @detector.PiiKind::Email, .. }),
  )
  assert_true(
    @detector.detect_cell("13800138000")
    is Some({ kind: @detector.PiiKind::ChinaPhone, .. }),
  )
  assert_true(
    @detector.detect_cell("4532015112830366")
    is Some({ kind: @detector.PiiKind::BankCard, .. }),
  )
  assert_true(
    @detector.detect_cell("10.0.0.42")
    is Some({ kind: @detector.PiiKind::Ipv4, .. }),
  )
  assert_true(@detector.detect_cell("SKU-9988") is None)
}

///|
test "header heuristics handle chinese english and non-pii names" {
  assert_eq(
    @detector.infer_header_hint("客户姓名"),
    Some(@detector.PiiKind::PersonName),
  )
  assert_eq(
    @detector.infer_header_hint("收货地址"),
    Some(@detector.PiiKind::Address),
  )
  assert_eq(
    @detector.infer_header_hint("customer_email"),
    Some(@detector.PiiKind::Email),
  )
  assert_eq(
    @detector.infer_header_hint("联系电话"),
    Some(@detector.PiiKind::ChinaPhone),
  )
  // Product / brand names must not be falsely flagged as person names.
  assert_eq(@detector.infer_header_hint("product_name"), None)
  assert_eq(@detector.infer_header_hint("商品名称"), None)
}

///|
test "scan_table detects pii columns by both header and cell content" {
  let raw = "order_id,客户姓名,c_hidden,product_name,收货地址\n" +
    "ORD-1,张三,13800138000,机械键盘,上海市浦东新区世纪大道1号\n" +
    "ORD-2,李四,13900139000,无线鼠标,北京市海淀区中关村大街8号\n"
  let table = @csv.parse(raw)
  let profiles = @detector.scan_table(table)
  assert_eq(profiles.length(), 5)
  assert_eq(profiles[0].inferred_kind, None)
  assert_eq(profiles[1].inferred_kind, Some(@detector.PiiKind::PersonName))
  // Even with cryptic header `c_hidden`, cell values reveal ChinaPhone.
  assert_eq(profiles[2].inferred_kind, Some(@detector.PiiKind::ChinaPhone))
  assert_eq(profiles[3].inferred_kind, None)
  assert_eq(profiles[4].inferred_kind, Some(@detector.PiiKind::Address))
}
