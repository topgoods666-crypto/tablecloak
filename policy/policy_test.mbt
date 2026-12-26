///|
test "partial_mask formats phone email id card name and ipv4 cleanly" {
  assert_eq(
    @policy.partial_mask("13800138000", @detector.PiiKind::ChinaPhone),
    "138****8000",
  )
  assert_eq(
    @policy.partial_mask("alice@example.com", @detector.PiiKind::Email),
    "al***@example.com",
  )
  assert_eq(
    @policy.partial_mask("11010519491231002X", @detector.PiiKind::ChinaIdCard),
    "1101**********002X",
  )
  assert_eq(
    @policy.partial_mask("张三丰", @detector.PiiKind::PersonName),
    "张**",
  )
  assert_eq(
    @policy.partial_mask("192.168.10.25", @detector.PiiKind::Ipv4),
    "192.168.*.*",
  )
}

///|
test "salted_hash is deterministic and salt-sensitive" {
  let h1 = @policy.salted_hash("13800138000", "salt-a")
  let h2 = @policy.salted_hash("13800138000", "salt-a")
  let h3 = @policy.salted_hash("13800138000", "salt-b")
  assert_eq(h1, h2)
  assert_not_eq(h1, h3)
  assert_true(h1.has_prefix("h_"))
  assert_eq(h1.length(), 18)
}

///|
test "generalize_number and date truncation bucket values properly" {
  assert_eq(@policy.generalize_number("27", 10), "20-29")
  assert_eq(@policy.generalize_number("154.8", 100), "100-199")
  assert_eq(@policy.generalize_number("not-a-number", 10), "not-a-number")
  assert_eq(@policy.generalize_date_year("2026-12-26"), "2026")
  assert_eq(@policy.generalize_date_month("2026/3/9"), "2026-03")
}

///|
test "policy resolve honors exempt columns explicit rules and kind overrides" {
  let pol = @policy.CloakPolicy::default()
    .with_exempt("public_contact")
    .with_column_rule("age", @policy.MaskStrategy::GeneralizeNumber(10))
    .with_kind_strategy(
      @detector.PiiKind::Email,
      @policy.MaskStrategy::PartialMask,
    )
  let (s1, _) = pol.resolve("public_contact", Some(@detector.PiiKind::Email))
  assert_eq(s1, @policy.MaskStrategy::Keep)
  let (s2, _) = pol.resolve("age", None)
  assert_eq(s2, @policy.MaskStrategy::GeneralizeNumber(10))
  let (s3, _) = pol.resolve("user_email", Some(@detector.PiiKind::Email))
  assert_eq(s3, @policy.MaskStrategy::PartialMask)
  let (s4, _) = pol.resolve("phone", Some(@detector.PiiKind::ChinaPhone))
  assert_eq(s4, @policy.MaskStrategy::Tokenize)
}
