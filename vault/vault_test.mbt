///|
test "vault tokenize is deterministic and preserves join keys" {
  let v = @vault.Vault::new()
  let t1 = v.tokenize(@detector.PiiKind::ChinaPhone, "13800138000")
  let t2 = v.tokenize(@detector.PiiKind::ChinaPhone, "13900139000")
  let t3 = v.tokenize(@detector.PiiKind::ChinaPhone, "13800138000")
  let e1 = v.tokenize(@detector.PiiKind::Email, "alice@example.com")
  assert_eq(t1, "PHONE_0001")
  assert_eq(t2, "PHONE_0002")
  assert_eq(t3, "PHONE_0001")
  assert_eq(e1, "EMAIL_0001")
  assert_eq(v.len(), 3)
  assert_eq(v.detokenize("PHONE_0001"), Some("13800138000"))
  assert_eq(v.detokenize("EMAIL_0001"), Some("alice@example.com"))
  assert_eq(v.detokenize("PHONE_9999"), None)
}

///|
test "vault supports custom namespace and free-text restoration" {
  let v = @vault.Vault::new(namespace_prefix="TC")
  let name_tok = v.tokenize(@detector.PiiKind::PersonName, "张三")
  let phone_tok = v.tokenize(@detector.PiiKind::ChinaPhone, "13800138000")
  assert_eq(name_tok, "TC_NAME_0001")
  assert_eq(phone_tok, "TC_PHONE_0001")
  let ai_summary = "最高复购客户为 TC_NAME_0001，联系电话 TC_PHONE_0001。"
  let restored = v.detokenize_text(ai_summary)
  assert_eq(
    restored, "最高复购客户为 张三，联系电话 13800138000。",
  )
}

///|
test "vault json roundtrip preserves entries and continues counters without collision" {
  let v = @vault.Vault::new(namespace_prefix="SAFE")
  let p1 = v.tokenize(@detector.PiiKind::ChinaPhone, "13800138000")
  let e1 = v.tokenize(@detector.PiiKind::Email, "ops@shop.cn")
  let serialized = v.to_json_string()
  let reloaded = @vault.Vault::from_json_string(serialized)
  assert_eq(reloaded.len(), 2)
  assert_eq(reloaded.detokenize(p1), Some("13800138000"))
  assert_eq(reloaded.detokenize(e1), Some("ops@shop.cn"))
  assert_eq(reloaded.tokenize(@detector.PiiKind::ChinaPhone, "13800138000"), p1)
  let p2 = reloaded.tokenize(@detector.PiiKind::ChinaPhone, "13900139000")
  assert_eq(p2, "SAFE_PHONE_0002")
}

///|
test "vault deserialization rejects bad version and duplicate tokens" {
  let bad_ver = "{\"version\":99,\"entries\":[]}"
  let r1 : Result[@vault.Vault, @vault.VaultError] = Ok(
    @vault.Vault::from_json_string(bad_ver),
  ) catch {
    err => Err(err)
  }
  assert_true(r1 is Err(@vault.VaultError::UnsupportedVersion(99)))
  let dup = "{\"version\":1,\"entries\":[{\"token\":\"PHONE_0001\",\"original\":\"13800138000\",\"kind\":\"china_phone\"},{\"token\":\"PHONE_0001\",\"original\":\"13900139000\",\"kind\":\"china_phone\"}]}"
  let r2 : Result[@vault.Vault, @vault.VaultError] = Ok(
    @vault.Vault::from_json_string(dup),
  ) catch {
    err => Err(err)
  }
  assert_true(r2 is Err(@vault.VaultError::DuplicateToken("PHONE_0001")))
}
