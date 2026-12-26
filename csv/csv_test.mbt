///|
test "parse basic csv with headers" {
  let raw = "name,phone,city\nAlice,13800138000,Shanghai\nBob,13900139000,Beijing\n"
  let table = @csv.parse(raw)
  assert_eq(table.headers, ["name", "phone", "city"])
  assert_eq(table.row_count(), 2)
  assert_eq(table.col_count(), 3)
  assert_eq(table.rows[0], ["Alice", "13800138000", "Shanghai"])
  assert_eq(table.rows[1], ["Bob", "13900139000", "Beijing"])
  assert_eq(table.column_index("phone"), Some(1))
  assert_eq(table.column_index("missing"), None)
}

///|
test "parse quoted fields with commas escaped quotes and newlines" {
  let raw = "id,note\n1,\"hello, \"\"world\"\"\"\n2,\"line1\nline2\"\n"
  let table = @csv.parse(raw)
  assert_eq(table.row_count(), 2)
  assert_eq(table.rows[0][1], "hello, \"world\"")
  assert_eq(table.rows[1][1], "line1\nline2")
}

///|
test "parse reports unclosed quote error" {
  let raw = "a,b\n1,\"unclosed"
  let result : Result[@csv.CsvTable, @csv.CsvError] = Ok(@csv.parse(raw)) catch {
    err => Err(err)
  }
  assert_true(result is Err(@csv.CsvError::UnclosedQuote(2)))
}

///|
test "sniff delimiter detects tab and semicolon" {
  let tsv = "name\tphone\tcity\n张三\t13800138000\t上海\n"
  assert_eq(@csv.sniff_delimiter(tsv), '\t')
  let semi = "name;email;amount\nAlice;a@example.com;12,34\nBob;b@example.com;56,78\n"
  assert_eq(@csv.sniff_delimiter(semi), ';')
}

///|
test "parse_auto and serialize roundtrip with bom crlf and chinese text" {
  let raw = "\u{FEFF}姓名,地址,备注\r\n张三,\"上海市,浦东新区\",\"含\"\"引号\"\"与\n换行\"\r\n李四,,正常\r\n"
  let table = @csv.parse_auto(raw)
  assert_eq(table.dialect.has_bom, true)
  assert_eq(table.dialect.line_ending, @csv.LineEnding::CrLf)
  assert_eq(table.rows[0][1], "上海市,浦东新区")
  assert_eq(table.rows[0][2], "含\"引号\"与\n换行")
  assert_eq(table.rows[1][1], "")
  let out = @csv.serialize(table)
  assert_eq(out, raw)
  let reparsed = @csv.parse_auto(out)
  assert_eq(reparsed, table)
}

///|
test "clone does not alias original rows" {
  let raw = "k,v\n1,a\n"
  let table = @csv.parse(raw)
  let copied = table.clone()
  copied.rows[0][1] = "mutated"
  assert_eq(table.rows[0][1], "a")
  assert_eq(copied.rows[0][1], "mutated")
}
