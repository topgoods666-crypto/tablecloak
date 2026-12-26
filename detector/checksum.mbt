///|
fn is_ascii_digit(ch : Char) -> Bool {
  ch >= '0' && ch <= '9'
}

///|
fn digit_value(ch : Char) -> Int32 {
  ch.to_int() - '0'.to_int()
}

///|
fn is_valid_china_province(code : Int32) -> Bool {
  match code {
    11 | 12 | 13 | 14 | 15 => true
    21 | 22 | 23 => true
    31 | 32 | 33 | 34 | 35 | 36 | 37 => true
    41 | 42 | 43 | 44 | 45 | 46 => true
    50 | 51 | 52 | 53 | 54 => true
    61 | 62 | 63 | 64 | 65 => true
    71 | 81 | 82 => true
    _ => false
  }
}

///|
fn is_leap_year(year : Int32) -> Bool {
  (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

///|
fn is_valid_birth_date(year : Int32, month : Int32, day : Int32) -> Bool {
  if year < 1900 || year > 2099 {
    return false
  }
  if month < 1 || month > 12 {
    return false
  }
  let max_day = match month {
    1 | 3 | 5 | 7 | 8 | 10 | 12 => 31
    4 | 6 | 9 | 11 => 30
    2 => if is_leap_year(year) { 29 } else { 28 }
    _ => 0
  }
  day >= 1 && day <= max_day
}

///|
/// Validate an 18-digit Mainland China Resident Identity Card number
/// according to GB 11643-1999 (province prefix, calendar birth date, and ISO 7064 Mod 11-2 check digit).
pub fn is_valid_china_id(value : String) -> Bool {
  let trimmed = value.trim().to_owned()
  let chars = trimmed.to_array()
  if chars.length() != 18 {
    return false
  }
  for i = 0; i < 17; i = i + 1 {
    if !is_ascii_digit(chars[i]) {
      return false
    }
  }
  let last = chars[17]
  if !is_ascii_digit(last) && last != 'X' && last != 'x' {
    return false
  }
  let province = digit_value(chars[0]) * 10 + digit_value(chars[1])
  if !is_valid_china_province(province) {
    return false
  }
  let year = digit_value(chars[6]) * 1000 +
    digit_value(chars[7]) * 100 +
    digit_value(chars[8]) * 10 +
    digit_value(chars[9])
  let month = digit_value(chars[10]) * 10 + digit_value(chars[11])
  let day = digit_value(chars[12]) * 10 + digit_value(chars[13])
  if !is_valid_birth_date(year, month, day) {
    return false
  }
  let weights : Array[Int32] = [
    7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2,
  ]
  let check_table : Array[Char] = [
    '1', '0', 'X', '9', '8', '7', '6', '5', '4', '3', '2',
  ]
  let mut sum = 0
  for i = 0; i < 17; i = i + 1 {
    sum = sum + digit_value(chars[i]) * weights[i]
  }
  let expected = check_table[sum % 11]
  let actual = if last == 'x' { 'X' } else { last }
  actual == expected
}

///|
/// Validate a payment / bank card number (13–19 digits, optionally grouped with spaces or hyphens)
/// using the Luhn checksum algorithm and rejecting trivial all-identical digit strings.
pub fn is_valid_bank_card(value : String) -> Bool {
  let trimmed = value.trim().to_owned()
  let chars = trimmed.to_array()
  if chars.length() == 0 {
    return false
  }
  let digits : Array[Int32] = []
  for ch in chars {
    if is_ascii_digit(ch) {
      digits.push(digit_value(ch))
    } else if ch == ' ' || ch == '-' {
      continue
    } else {
      return false
    }
  }
  let len = digits.length()
  if len < 13 || len > 19 {
    return false
  }
  // Reject 18-digit values that are valid China IDs so IDs are not misclassified as bank cards.
  if len == 18 && is_valid_china_id(trimmed) {
    return false
  }
  // Reject bank cards starting with 0 or consisting of all identical digits.
  if digits[0] == 0 {
    return false
  }
  let first = digits[0]
  let mut all_same = true
  for d in digits {
    if d != first {
      all_same = false
      break
    }
  }
  if all_same {
    return false
  }
  let mut sum = 0
  let mut double_next = false
  for i = len - 1; i >= 0; i = i - 1 {
    let mut d = digits[i]
    if double_next {
      d = d * 2
      if d > 9 {
        d = d - 9
      }
    }
    sum = sum + d
    double_next = !double_next
  }
  sum % 10 == 0
}
