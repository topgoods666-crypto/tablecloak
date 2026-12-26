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
