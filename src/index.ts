// privacy-filter —— 在文本进入 LLM 前过滤 PII 与密钥。
// TypeScript 版（RE2 引擎），与 Go 版行为对齐。
export { Filter, mergeSpans } from "./filter.js";
export { detectPII } from "./pii.js";
export { SecretDetector } from "./secrets.js";
export { shannonEntropy } from "./entropy.js";
export { redactFile, redactStream } from "./file/redact-file.js";
export type { Entity, Result, Span } from "./types.js";
export type { RedactStats, RedactStreamOptions, RedactFileOptions } from "./file/redact-file.js";
