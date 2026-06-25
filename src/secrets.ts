// 密钥 / 凭证检测。复刻 Go 的 secrets.go：gitleaks 规则 + 上下文口令 + 高熵兜底。
// 三条检测路 + 一整套误报抑制（路径/UUID/hash/业务 ID/占位符/JSON 噪声）。
import { readFileSync } from "node:fs";
import { parse as parseTOML } from "smol-toml";

import {
  compile,
  compileTest,
  findAllIndex,
  findAllSubmatch,
  test,
  type RE2,
} from "./regex.js";
import { shannonEntropy } from "./entropy.js";
import type { Span } from "./types.js";

const entropyMin = 4.0; // 高熵兜底默认阈值（贴近 gitleaks 经验值）
const entropyMinStrict = 4.8; // 周围无密钥语义关键词时启用，进一步压低误报
const contextLookback = 30; // hasSecretContext 往前回溯字节数（此处为 UTF-16 码元）

// 上下文型口令：藏在句子里的密码/token，如「我的密码是 hunter2」「api_key: xxx」。
const reContextSecret = compile(
  String.raw`(?i)(密码|口令|密钥|password|passwd|pwd|secret|token|api[_\s-]?key)\s*(?:是|为|:|：|=)\s*['"]?([^\s'"，。；;]{4,})`,
  { indices: true },
);

// JSON 键值层（相对 Go 原版的增强）：锚定 "敏感键":"值" 的结构化日志形态，
// 掩 value（第 2 组）。键名已明确表示敏感，故不走熵门槛——这正是 Go/上下文层会漏的
// {"password":"s3cr3tP@ss"}、带前缀的 2026 INFO {...} 等。仅匹配双引号 JSON 结构，误报低。
//
// 取舍：本层【有意】不套用 Route 1/3 的 URL/路径跳过逻辑。键名是强信号，宁可多掩一个
// 形如 URL 的非密钥值（如 {"api_key":"https://docs…"} 的文档链接），也不能漏掉
// {"password":"http://user:pass@host"} 这种含凭据的 URL ——对隐私过滤而言后者危害更大。
const reJsonSecret = compile(
  String.raw`(?i)"(密码|口令|密钥|令牌|凭证|password|passwd|pwd|secret|token|api[_\s-]?key|access[_\s-]?token|refresh[_\s-]?token|auth[_\s-]?token|client[_\s-]?secret|private[_\s-]?key|apikey|accesstoken|secretkey|authorization)"\s*:\s*"([^"]*)"`,
  { indices: true },
);

// 高熵兜底：抓不匹配任何已知格式的随机串。
const reEntropyToken = compile(String.raw`[A-Za-z0-9+/=_\-]{20,}`);

// 密钥语义关键词。命中保留 entropyMin；不命中则用 entropyMinStrict 收紧阈值。
const reSecretContext = compile(
  String.raw`(?i)(?:password|passwd|pwd|secret|token|api[_\s-]?key|access[_\s-]?key|bearer|authorization|credential|jwt|密码|口令|密钥|凭证|令牌|鉴权)`,
);

// 路径/URL/哈希边界字符。
const pathBoundaryChars = String.raw`/\:.@?=`;
const pathInternalChars = String.raw`/\:`;

// 协议/哈希前缀，候选串左侧短回溯命中即视作路径片段。
const urlPrefixes = [
  "http://", "https://", "ftp://", "ssh://",
  "s3://", "gs://", "oss://",
  "git@", "sha256:", "sha1:", "md5:",
];

// 强上下文判定时允许出现在“关键词”和“候选串”之间的字符（真正的赋值分隔符）。
const assignmentChars = " \t\r\n=:'\"";

// Post validators —— 命中后再过一遍“明显不是密钥”的形态识别。
const reTemplateVar = compileTest(
  String.raw`^(?:\{\{[^{}]+\}\}|\$\{[^{}]+\}|%\{[^{}]+\}|<[^<>]+>)$`,
);
const reUUID = compileTest(
  String.raw`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`,
);
const reHexOnly = compileTest(String.raw`^[0-9a-fA-F]+$`);

// 业务标识符的常见变量名后缀。`order_id=xxxxx` 这类不应被当密钥。
const benignIDSuffixes = ["_id", "_uuid", "_uid", "_oid", "_no", "_seq"];

// HTTP Authorization header 的标准形态：Authorization: <scheme> <value>。
const reAuthHeaderPrefix = compileTest(
  String.raw`(?i)\bauthorization\s*:\s*(?:basic|bearer|digest|ntlm|hmac|token)\s+$`,
);

// 仅 Route 1（gitleaks）用：判断命中是否落在 URL/域名上下文里。
const reHostPortPrefix = compileTest(String.raw`^[A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z0-9-]+:`);

function looksLikeURLMatch(s: string): boolean {
  if (s.includes("://")) return true;
  return test(reHostPortPrefix, s);
}

// 常见占位符词。命中的 value 含这些词时跳过 —— 占位符不是真值。
const commonPlaceholders = [
  "REPLACE_ME", "REPLACE_THIS", "REPLACE_WITH",
  "YOUR_KEY", "YOUR_TOKEN", "YOUR_SECRET", "YOUR_API_KEY", "YOUR_PASSWORD",
  "INSERT_HERE", "INSERT_KEY", "INSERT_TOKEN",
  "PLACEHOLDER", "EXAMPLE_KEY", "EXAMPLE_TOKEN",
  "TODO", "FIXME", "XXXX",
];

function isLikelyPlaceholder(s: string): boolean {
  const upper = s.toUpperCase();
  return commonPlaceholders.some((p) => upper.includes(p));
}

// hasJSONNoise 命中含 `,` —— 单 token 的真密钥不会有 `,`。
function hasJSONNoise(s: string): boolean {
  return s.includes(",");
}

interface SecretRule {
  id: string;
  re: RE2;
  keywords: string[]; // 已小写；空表示该规则总是参与
  entropy: number;
  secretGroup: number;
}

// gitleaks.toml 的最小结构。
interface TomlRule {
  id?: string;
  regex?: string;
  keywords?: string[];
  entropy?: number;
  secretGroup?: number;
}

export class SecretDetector {
  readonly rules: SecretRule[] = [];
  skipped = 0; // 因正则语法不兼容被跳过的规则数（RE2 下通常为 0）

  static fromTOML(tomlPath: string): SecretDetector {
    const sd = new SecretDetector();
    if (tomlPath === "") {
      sd.loadBuiltin();
      return sd;
    }
    const raw = readFileSync(tomlPath, "utf8");
    const cfg = parseTOML(raw) as { rules?: TomlRule[] };
    for (const r of cfg.rules ?? []) {
      if (!r.regex) continue;
      let re: RE2;
      try {
        re = compile(r.regex, { indices: true });
      } catch {
        sd.skipped++;
        continue;
      }
      const kws = (r.keywords ?? []).map((k) => k.toLowerCase());
      sd.rules.push({
        id: r.id ?? "",
        re,
        keywords: kws,
        entropy: r.entropy ?? 0,
        secretGroup: r.secretGroup ?? 0,
      });
    }
    if (sd.rules.length === 0) sd.loadBuiltin();
    return sd;
  }

  // loadBuiltin 在 gitleaks.toml 缺失时提供一组兜底规则。
  private loadBuiltin(): void {
    const builtin: Array<{ id: string; pat: string; kws: string[] }> = [
      { id: "openai-key", pat: String.raw`sk-(?:proj-)?[A-Za-z0-9_-]{20,}`, kws: ["sk-"] },
      { id: "aws-access-key", pat: String.raw`AKIA[0-9A-Z]{16}`, kws: ["akia"] },
      { id: "github-token", pat: String.raw`gh[pousr]_[A-Za-z0-9]{36,}`, kws: ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"] },
      { id: "google-api-key", pat: String.raw`AIza[0-9A-Za-z_-]{35}`, kws: ["aiza"] },
      { id: "slack-token", pat: String.raw`xox[baprs]-[0-9A-Za-z-]{10,}`, kws: ["xox"] },
      { id: "jwt", pat: String.raw`eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`, kws: ["eyj"] },
      { id: "private-key", pat: String.raw`-----BEGIN[A-Z ]*PRIVATE KEY-----`, kws: ["private key"] },
    ];
    for (const b of builtin) {
      this.rules.push({ id: b.id, re: compile(b.pat, { indices: true }), keywords: b.kws, entropy: 0, secretGroup: 0 });
    }
  }

  // detect 返回密钥/凭证的命中区间。
  detect(text: string): Span[] {
    const spans: Span[] = [];
    const low = text.toLowerCase();

    // Route 1 — gitleaks 规则：关键词预筛 → 跑正则
    for (const r of this.rules) {
      if (!ruleApplies(r, low)) continue;
      for (const m of findAllSubmatch(r.re, text)) {
        const whole = m[0]!;
        let s = whole[0];
        let e = whole[1];
        const g = r.secretGroup;
        if (g > 0 && m[g]) {
          s = m[g]![0];
          e = m[g]![1];
        }
        if (s < 0 || s >= e) continue;
        if (r.entropy > 0 && shannonEntropy(text.slice(s, e)) < r.entropy) continue;
        const cand = text.slice(s, e);
        if (
          looksLikeURLMatch(cand) ||
          isTemplateVar(cand) || isHexHash(cand) || isUUID(cand) ||
          isBusinessIDAssignment(cand) ||
          isLikelyPlaceholder(cand) || hasJSONNoise(cand)
        ) {
          continue;
        }
        spans.push({ start: s, end: e, label: "[密钥]" });
      }
    }

    // Route 2 — 上下文口令：只脱掉 value（第 2 个分组）
    for (const m of findAllSubmatch(reContextSecret, text)) {
      const v = m[2];
      if (!v) continue;
      const value = text.slice(v[0], v[1]);
      if (isTemplateVar(value)) continue; // 模板变量不是真值
      // 低熵短串（占位符 / "null" / "abc" 等）跳过；长度按 UTF-8 字节对齐 Go
      if (Buffer.byteLength(value, "utf8") <= 16 && shannonEntropy(value) < 3.0) continue;
      spans.push({ start: v[0], end: v[1], label: "[密钥]" });
    }

    // Route 2b — JSON 键值（"敏感键":"值"）：键名已明确表示敏感，不走熵门槛。
    // 覆盖 {"password":"x"} 与带前缀的结构化日志行（Go/上下文层会漏）。
    for (const m of findAllSubmatch(reJsonSecret, text)) {
      const v = m[2];
      if (!v || v[0] >= v[1]) continue; // 空值不脱
      const value = text.slice(v[0], v[1]);
      if (isTemplateVar(value)) continue; // ${X} / {{X}} 不是真值
      spans.push({ start: v[0], end: v[1], label: "[密钥]" });
    }

    // Route 3 — 高熵兜底
    for (const [s, e] of findAllIndex(reEntropyToken, text)) {
      const cand = text.slice(s, e);
      const strong = hasStrongSecretContext(text, s, e);
      // 强上下文凌驾于路径检查：避免 Bearer abc/xyz== 被路径规则误放
      if (!strong && isOnPathOrURLBoundary(text, s, e)) continue;
      if (isTemplateVar(cand) || isHexHash(cand) || isUUID(cand) || isBusinessIDAssignment(cand)) continue;
      let threshold = entropyMin;
      if (!hasSecretContext(text, s, e)) threshold = entropyMinStrict;
      if (shannonEntropy(cand) >= threshold) spans.push({ start: s, end: e, label: "[密钥]" });
    }

    return spans;
  }
}

// isOnPathOrURLBoundary 判断 [start,end) 是否处于路径 / URL / 哈希等“非密钥”上下文。
function isOnPathOrURLBoundary(text: string, start: number, end: number): boolean {
  if (containsAny(text.slice(start, end), pathInternalChars)) return true;
  if (start > 0 && pathBoundaryChars.includes(text[start - 1]!)) return true;
  if (end < text.length && pathBoundaryChars.includes(text[end]!)) return true;
  const lo = Math.max(0, start - 8);
  const look = text.slice(lo, start);
  return urlPrefixes.some((p) => look.includes(p));
}

// hasSecretContext 检查 [start-contextLookback, end) 区间是否出现密钥语义关键词。
function hasSecretContext(text: string, start: number, end: number): boolean {
  const lo = Math.max(0, start - contextLookback);
  return test(reSecretContext, text.slice(lo, end));
}

// hasStrongSecretContext 更严：要求关键词紧贴候选串，中间只能是赋值分隔字符。
function hasStrongSecretContext(text: string, start: number, end: number): boolean {
  const lo = Math.max(0, start - contextLookback);
  if (test(reAuthHeaderPrefix, text.slice(lo, start))) return true;
  const region = text.slice(lo, end);
  const locs = findAllIndex(reSecretContext, region);
  if (locs.length === 0) return false;
  const last = locs[locs.length - 1]!;
  const candStartInRegion = start - lo;
  if (last[0] >= candStartInRegion) return true; // 关键词本身就在候选串里
  const between = region.slice(last[1], candStartInRegion);
  for (const ch of between) {
    if (!assignmentChars.includes(ch)) return false;
  }
  return true;
}

function isTemplateVar(s: string): boolean {
  return test(reTemplateVar, s);
}

function isHexHash(s: string): boolean {
  const n = s.length;
  return (n === 32 || n === 40 || n === 64) && test(reHexOnly, s);
}

function isUUID(s: string): boolean {
  return test(reUUID, s);
}

// isBusinessIDAssignment 看 = 左边的变量名是否以业务 ID 后缀结尾（_id / _uuid / _no ...）。
function isBusinessIDAssignment(s: string): boolean {
  const eq = s.indexOf("=");
  if (eq <= 0) return false;
  const name = s.slice(0, eq).toLowerCase();
  for (const k of ["key", "secret", "token", "auth", "password", "credential"]) {
    if (name.includes(k)) return false;
  }
  return benignIDSuffixes.some((suf) => name.endsWith(suf));
}

// ruleApplies 做关键词预筛。
function ruleApplies(r: SecretRule, lowText: string): boolean {
  if (r.keywords.length === 0) return true;
  return r.keywords.some((kw) => lowText.includes(kw));
}

// containsAny ≈ Go strings.ContainsAny：s 是否含 chars 里的任一字符。
function containsAny(s: string, chars: string): boolean {
  for (const c of s) {
    if (chars.includes(c)) return true;
  }
  return false;
}
