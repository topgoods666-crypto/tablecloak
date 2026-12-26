# tablecloak

**Zero-dependency tabular/CSV PII scanner, referentially consistent anonymizer, and lossless reversible restoration engine in MoonBit.**

`tablecloak` 是一款纯 MoonBit 编写、零外部依赖的表格（CSV / TSV）隐私脱敏与可逆还原引擎，可编译至 WebAssembly、JavaScript 与 Native 目标，数据全程本地离线处理、零出境。

## Why `tablecloak`?

在日常数据协作与 AI 分析中，直接把包含客户姓名、手机号、邮箱、身份证号、银行卡号的 CSV 表格发给大模型或外部协作方存在明显的隐私泄露风险；而简单打星号（如 `138****8000`）又会破坏分组统计、复购率计算和跨表外键关联。

`tablecloak` 提供了完整的本地闭环能力：

1. **高精度 PII 自动扫描**：结合中英文表头语义启发式与单元格格式/校验位验证（GB 11643-1999 18 位中国身份证校验码、Luhn 银行卡校验、中国/国际手机号、邮箱、IPv4、常见 API Key / JWT）。
2. **多种脱敏策略**：支持可逆一致性令牌化（`tokenize`）、格式保留部分掩码（`partial_mask`）、确定性加盐哈希（`hash`）、数值区间泛化（`generalize_number`）、日期截断（`generalize_date_year` / `generalize_date_month`）、自定义置空（`redact`）以及列白名单豁免。
3. **跨表外键一致性与 100% 无损还原**：通过共享 `Vault`（支持 JSON 序列化持久化），同一客户在 `customers.csv` 与 `orders.csv` 中获得完全一致的假名令牌（如 `PHONE_0001`），既不破坏分析统计，也能在分析完成后对表格或 AI 文本结论一键无损还原。
4. **结构化隐私审计报告**：自动输出 Markdown 与 JSON 风险体检报告，支持接入 CI/CD。

## Packages

| Package | Responsibility |
| :--- | :--- |
| `topgoods666-crypto/tablecloak/csv` | RFC 4180 CSV/TSV 解析、分隔符自动嗅探、BOM/CRLF/多行引号保留序列化 |
| `topgoods666-crypto/tablecloak/detector` | GB 11643 身份证与 Luhn 校验、手机/邮箱/IPv4/密钥识别、中英文表头与列级推断 |
| `topgoods666-crypto/tablecloak/policy` | 策略模型、无状态掩码/哈希/泛化转换器、JSON 策略配置解析 |
| `topgoods666-crypto/tablecloak/vault` | 一致性令牌保险箱、自由文本嵌入还原、Vault JSON 序列化与完整性校验 |
| `topgoods666-crypto/tablecloak/report` | 风险分级与 Markdown / JSON 隐私审计报告生成 |
| `topgoods666-crypto/tablecloak` | 高层门面 API（`scan_csv` / `audit_csv` / `cloak_csv` / `cloak_tables` / `restore_csv` / `restore_tables` / `restore_text`） |

## Quick Start

```mbt check
///|
test "readme quickstart: cloak and lossless restore" {
  let raw = "order_id,客户姓名,手机号,product_name\nO-1,张三,13800138000,机械键盘\nO-2,张三,13800138000,鼠标垫\n"
  let cloaked = @tablecloak.cloak_csv(raw)
  assert_false(cloaked.csv_text.contains("张三"))
  assert_false(cloaked.csv_text.contains("13800138000"))
  // Repeat customer keeps the exact same token across rows.
  assert_eq(cloaked.table.rows[0][2], cloaked.table.rows[1][2])
  // Persist vault as JSON and restore losslessly.
  let vault_json = cloaked.vault.to_json_string()
  let restored = @tablecloak.restore_csv_with_vault_json(
    cloaked.csv_text,
    vault_json,
  )
  assert_eq(restored.csv_text, raw)
}
```

## Running the Demo & Tests

```bash
# Run the full end-to-end demo (audit -> multi-table cloak -> AI summary restore -> table restore)
moon run cmd/main

# Static check with warnings denied
moon check --deny-warn

# Run all unit, integration, and README doctests across all targets
moon test --target all
```

Sample datasets and policy configuration are provided in [`examples/`](examples/).

## License

Apache-2.0
