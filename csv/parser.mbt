///|
/// Parse a CSV/TSV string into raw records following RFC 4180 quoting rules.
pub fn parse_records(
  input : String,
  dialect~ : CsvDialect = CsvDialect::default(),
) -> Array[Array[String]] raise CsvError {
  let chars = input.to_array()
  let n = chars.length()
  let mut idx = 0
  // Strip UTF-8 BOM (U+FEFF) if present at start of input.
  if n > 0 && chars[0] == '\u{FEFF}' {
    idx = 1
  }
  let records : Array[Array[String]] = []
  if idx >= n {
    return records
  }
  let mut current_row : Array[String] = []
  let mut field = StringBuilder()
  let mut in_quotes = false
  let mut field_started = false
  let mut quote_start_line = 1
  let mut line = 1
  while idx < n {
    let ch = chars[idx]
    if in_quotes {
      if ch == dialect.quote {
        if idx + 1 < n && chars[idx + 1] == dialect.quote {
          field.write_char(dialect.quote)
          idx = idx + 2
        } else {
          in_quotes = false
          idx = idx + 1
          // After closing quote, only delimiter, CR, LF, or EOF is valid.
          if idx < n {
            let next = chars[idx]
            if next != dialect.delimiter && next != '\r' && next != '\n' {
              raise CsvError::InvalidQuoteEscape(line)
            }
          }
        }
      } else {
        if ch == '\n' {
          line = line + 1
        }
        field.write_char(ch)
        idx = idx + 1
      }
    } else if ch == dialect.quote && !field_started {
      in_quotes = true
      field_started = true
      quote_start_line = line
      idx = idx + 1
    } else if ch == dialect.delimiter {
      current_row.push(field.to_string())
      field = StringBuilder()
      field_started = false
      idx = idx + 1
    } else if ch == '\r' || ch == '\n' {
      current_row.push(field.to_string())
      field = StringBuilder()
      field_started = false
      records.push(current_row)
      current_row = []
      if ch == '\r' && idx + 1 < n && chars[idx + 1] == '\n' {
        idx = idx + 2
      } else {
        idx = idx + 1
      }
      line = line + 1
    } else {
      field.write_char(ch)
      field_started = true
      idx = idx + 1
    }
  }
  if in_quotes {
    raise CsvError::UnclosedQuote(quote_start_line)
  }
  if field_started || current_row.length() > 0 {
    current_row.push(field.to_string())
    records.push(current_row)
  }
  records
}

///|
/// Parse a CSV/TSV string into a structured `CsvTable`.
pub fn parse(
  input : String,
  dialect~ : CsvDialect = CsvDialect::default(),
) -> CsvTable raise CsvError {
  let chars = input.to_array()
  let has_bom = chars.length() > 0 && chars[0] == '\u{FEFF}'
  let mut has_crlf = false
  for i = 0; i + 1 < chars.length(); i = i + 1 {
    if chars[i] == '\r' && chars[i + 1] == '\n' {
      has_crlf = true
      break
    }
  }
  let detected_dialect : CsvDialect = {
    delimiter: dialect.delimiter,
    quote: dialect.quote,
    has_header: dialect.has_header,
    line_ending: if has_crlf {
      LineEnding::CrLf
    } else {
      dialect.line_ending
    },
    has_bom: has_bom || dialect.has_bom,
  }
  let records = parse_records(input, dialect=detected_dialect)
  if records.length() == 0 {
    return { headers: [], rows: [], dialect: detected_dialect, }
  }
  if detected_dialect.has_header {
    let headers = records[0]
    let rows : Array[Array[String]] = []
    for i = 1; i < records.length(); i = i + 1 {
      rows.push(records[i])
    }
    { headers, rows, dialect: detected_dialect, }
  } else {
    { headers: [], rows: records, dialect: detected_dialect, }
  }
}
