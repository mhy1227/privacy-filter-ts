import { describe, it, expect } from "vitest";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

import { Filter, mergeSpans, shannonEntropy } from "../src/index.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const f = Filter.create(join(root, "rules", "gitleaks.toml"));

describe("结构化 PII", () => {
  it("脱敏邮箱", () => {
    const r = f.redact("联系 a@b.com 谢谢");
    expect(r.redacted).toBe("联系 [邮箱] 谢谢");
    expect(r.entities.map((e) => e.type)).toEqual(["[邮箱]"]);
  });

  it("脱敏中国手机号", () => {
    expect(f.redact("电话 13800138000").redacted).toBe("电话 [电话]");
  });

  it("脱敏身份证", () => {
    expect(f.redact("身份证 11010519491231002X").redacted).toBe("身份证 [身份证]");
  });

  it("Luhn 合法卡号脱敏，非法不脱", () => {
    expect(f.redact("卡号 4111111111111111").redacted).toBe("卡号 [银行卡]");
    expect(f.redact("数字 4111111111111112").hit).toBe(false); // Luhn 不过
  });

  it("脱敏 IPv4", () => {
    expect(f.redact("ip 192.168.1.100").redacted).toBe("ip [IP]");
  });
});

describe("密钥 / 凭证", () => {
  it("token=value 脱敏", () => {
    expect(f.redact("token=aB3xK9pLmN2qR7sT5vW1zYQwErTyUiOp").redacted).toBe("[密钥]");
  });

  it("上下文短密码脱敏", () => {
    expect(f.redact("我的密码是 Hunter2xyz").hit).toBe(true);
  });

  it("业务 ID / UUID / git SHA / 模板变量 不脱", () => {
    expect(f.redact("order_id=aB3xK9pLmN2qR7sT5vW1zY").hit).toBe(false);
    expect(f.redact("trace_id=550e8400-e29b-41d4-a716-446655440000").hit).toBe(false);
    expect(f.redact("commit=9f86d081884c7d659a2feaa0c55ad015").hit).toBe(false);
    expect(f.redact("token=${TOKEN}").hit).toBe(false);
  });

  it("路径 / URL 里的高熵段不脱", () => {
    expect(f.redact("/tmp/AbCdEfGh1234567890XyZQwErTyUiOp.log").hit).toBe(false);
    expect(f.redact("s3://bucket/aB3xK9pLmN2qR7sT5vW1zY/file.txt").hit).toBe(false);
  });
});

describe("mergeSpans", () => {
  it("丢弃无效区间、同起点取更长、贪心去重叠", () => {
    const merged = mergeSpans([
      { start: 5, end: 3, label: "x" }, // 无效(start>=end)，丢弃
      { start: 0, end: 4, label: "a" }, // 被更长的 b 覆盖
      { start: 0, end: 6, label: "b" }, // 同起点更长，胜出
      { start: 5, end: 8, label: "c" }, // 5 < lastEnd(6)，与 b 重叠，丢弃
    ]);
    expect(merged).toEqual([{ start: 0, end: 6, label: "b" }]);
  });

  it("不重叠的区间全部保留", () => {
    const merged = mergeSpans([
      { start: 10, end: 12, label: "b" },
      { start: 0, end: 3, label: "a" },
    ]);
    expect(merged).toEqual([
      { start: 0, end: 3, label: "a" },
      { start: 10, end: 12, label: "b" },
    ]);
  });
});

describe("shannonEntropy", () => {
  it("均匀分布熵更高", () => {
    expect(shannonEntropy("aaaaaaaa")).toBe(0);
    expect(shannonEntropy("abcdefgh")).toBeGreaterThan(2.9);
  });
});

// 移植自 Sensitive-Log-Cleaner 的结构化日志能力（相对 Go 原版的增强）
describe("JSON 结构化日志键值脱敏", () => {
  it("纯 JSON 敏感键（含短低熵值，不走熵门槛）", () => {
    expect(f.redact('{"password":"s3cr3tP@ss","user":"bob"}').redacted).toBe(
      '{"password":"[密钥]","user":"bob"}',
    );
  });
  it("带时间/级别前缀的 JSON 行", () =>
    expect(f.redact('2026-06-25 INFO {"token":"abc123"}').hit).toBe(true));
  it("嵌套 JSON", () =>
    expect(f.redact('{"data":{"api_key":"xyz"}}').hit).toBe(true));

  it("非敏感键不脱", () => expect(f.redact('{"user":"bob","age":30}').hit).toBe(false));
  it("模板变量不脱", () => expect(f.redact('{"password":"${PASS}"}').hit).toBe(false));
  it("空值不脱", () => expect(f.redact('{"password":""}').hit).toBe(false));
});
