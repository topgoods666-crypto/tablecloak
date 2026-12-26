///|
/// Sniff the most likely column delimiter (comma, tab, semicolon, or pipe)
/// from the first few non-empty lines of input while respecting quoted spans.
pub fn sniff_delimiter(input : String) -> Char {
  let candidates : Array[Char] = [',', '\t', ';', '|']
  let lines : Array[String] = []
  let chars = input.to_array()
  let mut idx = 0
  if chars.length() > 0 && chars[0] == '\u{FEFF}' {
    idx = 1
  }
  let mut cur = StringBuilder()
  let mut in_quotes = false
  while idx < chars.length() && lines.length() < 8 {
    let ch = chars[idx]
    if ch == '"' {
      in_quotes = !in_quotes
      cur.write_char(ch)
    } else if !in_quotes && (ch == '\r' || ch == '\n') {
      let s = cur.to_string()
      if !s.trim().is_empty() {
        lines.push(s)
      }
      cur = StringBuilder()
      if ch == '\r' && idx + 1 < chars.length() && chars[idx + 1] == '\n' {
        idx = idx + 1
      }
    } else {
      cur.write_char(ch)
    }
    idx = idx + 1
  }
  let tail = cur.to_string()
  if lines.length() < 8 && !tail.trim().is_empty() {
    lines.push(tail)
  }
  if lines.length() == 0 {
    return ','
  }
  let mut best_delim = ','
  let mut best_score = -1
  for delim in candidates {
    let counts : Array[Int32] = []
    for line in lines {
      let mut cnt = 0
      let mut q = false
      for ch in line.to_array() {
        if ch == '"' {
          q = !q
        } else if !q && ch == delim {
          cnt = cnt + 1
        }
      }
      counts.push(cnt)
    }
    let first = counts[0]
    if first == 0 {
      continue
    }
    let mut consistent = true
    let mut total = 0
    for c in counts {
      total = total + c
      if c != first {
        consistent = false
      }
    }
    let score = if consistent { total * 10 + first } else { total }
    if score > best_score {
      best_score = score
      best_delim = delim
    }
  }
  best_delim
}

///|
/// Parse CSV/TSV input with automatic delimiter, BOM, and line-ending detection.
pub fn parse_auto(
  input : String,
  has_header~ : Bool = true,
) -> CsvTable raise CsvError {
  let delim = sniff_delimiter(input)
  let dialect : CsvDialect = {
    delimiter: delim,
    quote: '"',
    has_header,
    line_ending: LineEnding::Lf,
    has_bom: false,
  }
  parse(input, dialect~)
}

///|
fn write_escaped_field(
  buf : StringBuilder,
  field : String,
  delimiter : Char,
  quote : Char,
) -> Unit {
  let chars = field.to_array()
  let mut needs_quote = false
  for ch in chars {
    if ch == delimiter || ch == quote || ch == '\r' || ch == '\n' {
      needs_quote = true
      break
    }
  }
  if !needs_quote {
    buf.write_string(field)
    return
  }
  buf.write_char(quote)
  for ch in chars {
    if ch == quote {
      buf.write_char(quote)
      buf.write_char(quote)
    } else {
      buf.write_char(ch)
    }
  }
  buf.write_char(quote)
}

///|
fn write_record_line(
  buf : StringBuilder,
  fields : Array[String],
  delimiter : Char,
  quote : Char,
  eol : String,
) -> Unit {
  for i = 0; i < fields.length(); i = i + 1 {
    if i > 0 {
      buf.write_char(delimiter)
    }
    write_escaped_field(buf, fields[i], delimiter, quote)
  }
  buf.write_string(eol)
}

///|
/// Serialize a `CsvTable` back into RFC 4180 text, preserving dialect, BOM, and line endings.
pub fn serialize(table : CsvTable) -> String {
  let buf = StringBuilder()
  if table.dialect.has_bom {
    buf.write_char('\u{FEFF}')
  }
  let eol = match table.dialect.line_ending {
    LineEnding::Lf => "\n"
    LineEnding::CrLf => "\r\n"
  }
  if table.dialect.has_header && table.headers.length() > 0 {
    write_record_line(
      buf,
      table.headers,
      table.dialect.delimiter,
      table.dialect.quote,
      eol,
    )
  }
  for row in table.rows {
    write_record_line(
      buf,
      row,
      table.dialect.delimiter,
      table.dialect.quote,
      eol,
    )
  }
  buf.to_string()
}
