///|
fn contains_any(text : String, keywords : Array[String]) -> Bool {
  for kw in keywords {
    if text.contains(kw) {
      return true
    }
  }
  false
}

///|
/// Infer a `PiiKind` hint from a bilingual (Chinese/English) column header name.
/// Explicitly avoids common non-personal name fields such as `product_name` or `item_name`.
pub fn infer_header_hint(header : String) -> PiiKind? {
  let norm = header.trim().to_owned().to_lower()
  if norm.is_empty() {
    return None
  }
  if contains_any(norm, [
      "secret", "api_key", "apikey", "access_key", "private_key", "token", "password",
      "passwd", "密钥", "密码", "令牌",
    ]) {
    return Some(PiiKind::SecretKey)
  }
  if contains_any(norm, [
      "id_card", "idcard", "national_id", "citizen_id", "identity_no", "身份证",
      "证件号",
    ]) {
    return Some(PiiKind::ChinaIdCard)
  }
  if contains_any(norm, [
      "bank_card", "bankcard", "card_no", "card_number", "credit_card", "debit_card",
      "银行卡", "卡号",
    ]) {
    return Some(PiiKind::BankCard)
  }
  if contains_any(norm, ["email", "e-mail", "mail", "邮箱", "邮件"]) {
    return Some(PiiKind::Email)
  }
  if contains_any(norm, [
      "phone", "mobile", "cell", "tel", "whatsapp", "手机", "电话", "联系方式",
      "联系电话",
    ]) {
    return Some(PiiKind::ChinaPhone)
  }
  if norm == "ip" ||
    contains_any(norm, [
      "ip_addr", "ipaddress", "client_ip", "remote_ip", "source_ip", "ip地址",
    ]) {
    return Some(PiiKind::Ipv4)
  }
  if contains_any(norm, [
      "address", "addr", "street", "shipping_addr", "home_addr", "地址", "收货地址",
      "住址", "联系地址",
    ]) {
    return Some(PiiKind::Address)
  }
  let non_person_name = contains_any(norm, [
    "product", "item", "sku", "goods", "shop", "store", "brand", "category", "file",
    "table", "column", "campaign", "city", "country", "商品", "产品", "店铺",
    "品牌", "类目", "文件", "城市",
  ])
  if !non_person_name &&
    (
      norm == "name" ||
      contains_any(norm, [
        "full_name", "fullname", "real_name", "realname", "customer_name", "user_name",
        "username", "buyer_name", "contact_name", "recipient", "姓名", "名字",
        "客户名", "联系人", "收件人", "买家",
      ])
    ) {
    return Some(PiiKind::PersonName)
  }
  None
}

///|
/// Scan every column of a `CsvTable` and infer its PII kind and confidence score.
pub fn scan_table(
  table : @csv.CsvTable,
  min_confidence~ : Double = 0.5,
) -> Array[ColumnProfile] {
  let col_count = table.col_count()
  let profiles : Array[ColumnProfile] = []
  for col = 0; col < col_count; col = col + 1 {
    let header = if col < table.headers.length() {
      table.headers[col]
    } else {
      "col_\{col}"
    }
    let header_hint = infer_header_hint(header)
    let mut non_empty = 0
    let counts : Map[PiiKind, Int32] = Map([])
    let sample_rows : Array[Int32] = []
    for r = 0; r < table.rows.length(); r = r + 1 {
      let row = table.rows[r]
      if col >= row.length() {
        continue
      }
      let cell = row[col].trim().to_owned()
      if cell.is_empty() {
        continue
      }
      non_empty = non_empty + 1
      match detect_cell(cell) {
        Some(det) => {
          let prev = counts.get(det.kind).unwrap_or(0)
          counts[det.kind] = prev + 1
          if sample_rows.length() < 5 {
            sample_rows.push(r)
          }
        }
        None => ()
      }
    }
    let mut best_kind : PiiKind? = None
    let mut best_count = 0
    for kind, cnt in counts {
      if cnt > best_count {
        best_count = cnt
        best_kind = Some(kind)
      }
    }
    let ratio = if non_empty > 0 {
      best_count.to_double() / non_empty.to_double()
    } else {
      0.0
    }
    let (inferred_kind, matched_count, confidence) = match
      (best_kind, header_hint) {
      (Some(ck), Some(hk)) =>
        if ck == hk {
          let conf = if ratio * 0.85 + 0.2 > 0.99 {
            0.99
          } else {
            ratio * 0.85 + 0.2
          }
          (Some(ck), best_count, conf)
        } else if ratio >= 0.6 {
          // Strong cell evidence takes precedence over an ambiguous header hint
          // (e.g., a phone column containing international +1 numbers).
          (Some(ck), best_count, ratio * 0.95)
        } else {
          (Some(hk), best_count, 0.7)
        }
      (Some(ck), None) =>
        if ratio >= min_confidence {
          (Some(ck), best_count, ratio * 0.95)
        } else {
          (None, best_count, ratio * 0.5)
        }
      (None, Some(hk)) =>
        match hk {
          PersonName | Address =>
            if non_empty > 0 {
              // Name/Address lack fixed checksums; rely on explicit header semantics.
              let samples : Array[Int32] = []
              for r = 0
                  r < table.rows.length() && samples.length() < 5
                  r = r + 1 {
                if col < table.rows[r].length() &&
                  !table.rows[r][col].trim().is_empty() {
                  samples.push(r)
                }
              }
              for s in samples {
                sample_rows.push(s)
              }
              (Some(hk), non_empty, 0.85)
            } else {
              (None, 0, 0.0)
            }
          _ => (None, 0, 0.25)
        }
      (None, None) => (None, 0, 0.0)
    }
    let final_kind = if confidence >= min_confidence {
      inferred_kind
    } else {
      None
    }
    profiles.push({
      col_index: col,
      header,
      inferred_kind: final_kind,
      header_hint,
      non_empty_count: non_empty,
      matched_count,
      confidence,
      sample_row_indices: sample_rows,
    })
  }
  profiles
}
