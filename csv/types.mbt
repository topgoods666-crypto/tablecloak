///|
/// Line ending style preserved across parse and serialize round-trips.
#derive(Eq, Debug)
pub(all) enum LineEnding {
  Lf
  CrLf
}

///|
/// Dialect options controlling how tabular text is parsed and formatted.
#derive(Eq, Debug)
pub(all) struct CsvDialect {
  delimiter : Char
  quote : Char
  has_header : Bool
  line_ending : LineEnding
  has_bom : Bool
}

///|
/// Create a standard RFC 4180 comma-separated dialect.
pub fn CsvDialect::default() -> CsvDialect {
  {
    delimiter: ',',
    quote: '"',
    has_header: true,
    line_ending: LineEnding::Lf,
    has_bom: false,
  }
}

///|
/// Create a tab-separated (TSV) dialect.
pub fn CsvDialect::tsv() -> CsvDialect {
  {
    delimiter: '\t',
    quote: '"',
    has_header: true,
    line_ending: LineEnding::Lf,
    has_bom: false,
  }
}

///|
/// Errors raised while parsing malformed CSV input.
#derive(Eq, Debug)
pub(all) suberror CsvError {
  UnclosedQuote(Int32)
  InvalidQuoteEscape(Int32)
}

///|
/// Coordinates of a specific cell within a parsed table (0-based row and column).
#derive(Eq, Debug)
pub(all) struct CellCoord {
  row : Int32
  col : Int32
}

///|
/// In-memory representation of a parsed CSV/TSV table.
#derive(Eq, Debug)
pub(all) struct CsvTable {
  headers : Array[String]
  rows : Array[Array[String]]
  dialect : CsvDialect
}

///|
/// Return the number of data rows (excluding header if present).
pub fn CsvTable::row_count(self : CsvTable) -> Int32 {
  self.rows.length()
}

///|
/// Return the number of columns in the table.
pub fn CsvTable::col_count(self : CsvTable) -> Int32 {
  if self.headers.length() > 0 {
    self.headers.length()
  } else if self.rows.length() > 0 {
    self.rows[0].length()
  } else {
    0
  }
}

///|
/// Look up a column index by header name (case-sensitive).
pub fn CsvTable::column_index(self : CsvTable, name : String) -> Int32? {
  for i = 0; i < self.headers.length(); i = i + 1 {
    if self.headers[i] == name {
      return Some(i)
    }
  }
  None
}

///|
/// Clone the table so transformations never mutate the caller's original data.
pub fn CsvTable::clone(self : CsvTable) -> CsvTable {
  let headers_copy : Array[String] = []
  for h in self.headers {
    headers_copy.push(h)
  }
  let rows_copy : Array[Array[String]] = []
  for row in self.rows {
    let r : Array[String] = []
    for cell in row {
      r.push(cell)
    }
    rows_copy.push(r)
  }
  { headers: headers_copy, rows: rows_copy, dialect: self.dialect, }
}
