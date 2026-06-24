// Filter 在文本进入 LLM 前过滤掉 PII 与密钥。复刻 Go 的 filter.go。
// 纯正则（RE2）、无模型、O(n)。创建后只读，可重复使用（Node 单线程，天然安全）。
import { detectPII } from "./pii.js";
import { SecretDetector } from "./secrets.js";
import type { Entity, Result, Span } from "./types.js";

export class Filter {
  private constructor(private readonly secrets: SecretDetector) {}

  // create 创建一个 Filter。gitleaksTOML 为 gitleaks 规则文件路径；
  // 传空字符串则只用内置兜底规则。文件存在但解析失败时抛出异常。
  static create(gitleaksTOML: string): Filter {
    return new Filter(SecretDetector.fromTOML(gitleaksTOML));
  }

  // stats 返回已加载的规则数，以及因语法不兼容被跳过的规则数。
  stats(): { rules: number; skipped: number } {
    return { rules: this.secrets.rules.length, skipped: this.secrets.skipped };
  }

  // redact 检测并脱敏文本。
  redact(text: string): Result {
    const spans: Span[] = [];
    spans.push(...detectPII(text)); // 结构化 PII
    spans.push(...this.secrets.detect(text)); // 密钥 / 凭证

    const merged = mergeSpans(spans);

    // 单遍扫描重建文本：merged 已按起点升序且互不重叠，O(n)
    let out = "";
    let prev = 0;
    for (const s of merged) {
      out += text.slice(prev, s.start);
      out += s.label;
      prev = s.end;
    }
    out += text.slice(prev);

    const entities: Entity[] = merged.map((s) => ({
      type: s.label,
      start: s.start,
      end: s.end,
      text: text.slice(s.start, s.end),
    }));

    return {
      redacted: out,
      hit: merged.length > 0,
      count: merged.length,
      entities,
    };
  }
}

// mergeSpans 丢弃无效与重叠区间：按起点升序、同起点取更长者，
// 贪心保留互不重叠的区间。（JS Array.sort 自 ES2019 起稳定，等价 Go SliceStable）
export function mergeSpans(spans: Span[]): Span[] {
  const valid = spans.filter((s) => s.start >= 0 && s.start < s.end);
  valid.sort((a, b) => {
    if (a.start !== b.start) return a.start - b.start;
    return b.end - a.end;
  });
  const merged: Span[] = [];
  let lastEnd = -1;
  for (const s of valid) {
    if (s.start >= lastEnd) {
      merged.push(s);
      lastEnd = s.end;
    }
  }
  return merged;
}
