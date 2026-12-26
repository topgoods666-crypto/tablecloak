///|
test "china id validation accepts valid synthetic ids and rejects bad checksums" {
  // Synthetic valid GB 11643-1999 test ID: 11010519491231002X
  assert_true(@detector.is_valid_china_id("11010519491231002X"))
  assert_true(@detector.is_valid_china_id("11010519491231002x"))
  // Leap-year date 2000-02-29: compute check digit => 310101200002290013
  // Weights sum check: 3*7+1*9+0*10+1*5+0*8+1*4+2*2+0*1+0*6+0*3+0*7+2*9+2*10+9*5+0*8+0*4+1*2
  // = 21+9+0+5+0+4+4+0+0+0+0+18+20+45+0+0+2 = 128; 128 % 11 = 7 -> table[7] = '5'
  assert_true(@detector.is_valid_china_id("310101200002290015"))
  // Invalid check digit
  assert_false(@detector.is_valid_china_id("110105194912310021"))
  // Invalid non-leap-year Feb 29 (1999-02-29)
  assert_false(@detector.is_valid_china_id("310101199902290015"))
  // Invalid province code 99
  assert_false(@detector.is_valid_china_id("99010519491231002X"))
  // Wrong length
  assert_false(@detector.is_valid_china_id("11010519491231002"))
}

///|
test "bank card luhn validation handles formatting and edge cases" {
  // Standard Luhn test Visa & UnionPay numbers
  assert_true(@detector.is_valid_bank_card("4532 0151 1283 0366"))
  assert_true(@detector.is_valid_bank_card("6222-0202-0001-2345-670"))
  // Invalid checksum (last digit flipped)
  assert_false(@detector.is_valid_bank_card("4532 0151 1283 0367"))
  // Too short / all zeros / non-digit letters
  assert_false(@detector.is_valid_bank_card("453201511283"))
  assert_false(@detector.is_valid_bank_card("0000000000000000"))
  assert_false(@detector.is_valid_bank_card("4532-ABCD-1283-0366"))
}
