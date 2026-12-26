///|
test "audit report classifies risks and renders markdown and json" {
  let profiles : Array[@detector.ColumnProfile] = [
    {
      col_index: 0,
      header: "order_id",
      inferred_kind: Option::None,
      header_hint: Option::None,
      non_empty_count: 2,
      matched_count: 0,
      confidence: 0.0,
      sample_row_indices: [],
    },
    {
      col_index: 1,
      header: "phone",
      inferred_kind: Some(@detector.PiiKind::ChinaPhone),
      header_hint: Some(@detector.PiiKind::ChinaPhone),
      non_empty_count: 2,
      matched_count: 2,
      confidence: 0.99,
      sample_row_indices: [0, 1],
    },
    {
      col_index: 2,
      header: "id_card",
      inferred_kind: Some(@detector.PiiKind::ChinaIdCard),
      header_hint: Some(@detector.PiiKind::ChinaIdCard),
      non_empty_count: 2,
      matched_count: 2,
      confidence: 0.99,
      sample_row_indices: [0, 1],
    },
  ]
  let rep = @report.build_audit_report("customers.csv", 2, profiles)
  assert_eq(rep.overall_risk, @report.RiskLevel::Critical)
  assert_eq(rep.sensitive_column_count, 2)
  let md = rep.to_markdown()
  assert_true(md.contains("# Privacy Audit Report: customers.csv"))
  assert_true(md.contains("CRITICAL"))
  assert_true(md.contains("china_id_card"))
  assert_true(md.contains("`tokenize`"))
  let js = rep.to_json_string()
  assert_true(js.contains("\"overall_risk\": \"CRITICAL\""))
  assert_true(js.contains("\"sensitive_column_count\": 2"))
}
