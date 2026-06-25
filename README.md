# Privacy Filter (TypeScript)

**English** | [简体中文](README.zh-CN.md)

Strip sensitive user data (PII / secrets) from text before it reaches an LLM.

> **A TypeScript fork of [packyme/privacy-filter](https://github.com/packyme/privacy-filter) (the Go original).**
> This is a secondary-development port that re-implements the Go project in TypeScript, behaviour-verified
> byte-for-byte against it. All detection logic and the gitleaks ruleset originate from the upstream project.

Uses the **RE2 engine** (via the `re2` package), the same engine Go's `regexp` uses — so it keeps
linear-time matching, no catastrophic backtracking (ReDoS), and all gitleaks rules compile natively.

---

## Three ways to use it

1. **Core package**: `import { Filter } from "privacy-filter"` straight into your gateway — redaction is one method call, no network hop.
2. **HTTP service**: `src/cmd/http.ts`, REST API.
3. **gRPC service**: `src/cmd/grpc.ts`, interface in `proto/filter.proto`.

The latter two are thin wrappers around the core package.

---

## Two detection layers

| Layer | Covers | Technique |
|---|---|---|
| Structured PII | Email, phone, national ID, bank card (Luhn-checked), IP | Regex |
| Secrets / credentials | API keys, tokens, private keys, passwords written in prose, unknown high-entropy strings | gitleaks ruleset (keyword pre-filter) + contextual regex + Shannon-entropy fallback |

Each layer emits `{start, end, label}` spans → spans are merged and de-overlapped → the text is rebuilt in a single pass.
Placeholders are typed and carry the entity kind — `[邮箱]` (email), `[电话]` (phone), `[身份证]` (national ID), `[银行卡]` (bank card), `[IP]`, `[密钥]` (secret) — and are irreversible.

> No person / place / organization name recognition — that needs an NER model, removed per requirements.
> High-risk identity data (national ID, bank card, secrets) is fully covered by regex.

> **Enhancement over the Go original**: an extra JSON structured-log layer masks
> `"sensitiveKey":"value"` shapes (e.g. `{"password":"x"}`, or a prefixed line like
> `2026 INFO {"token":"x"}`) — only the value is masked, the JSON structure is kept, and
> because the key name already signals sensitivity it bypasses the entropy gate. The Go
> version has no such layer (an intentional divergence here).

---

## Why RE2 (and not native `RegExp`)

The gitleaks ruleset (222 rules; 221 have a text regex, 1 is path-only) is written for RE2. The native
JS `RegExp` is a **backtracking** engine and differs from RE2 in two ways that matter here:

- **No linear-time guarantee** → some rules could catastrophically backtrack (ReDoS) on adversarial input.
- **No inline `(?i)` flag, `\z` silently becomes literal `z`** → 148 rules need conversion, 4 break silently.

Using `re2` sidesteps all of it: **all 221 text rules compile with zero conversion**, and the linear-time /
no-ReDoS guarantees are preserved. The cost is a native addon (won't run in browsers / edge runtimes).
If you need a browser/edge build, a pure-`RegExp` path is feasible with a rule converter — see the porting notes.

### Offset semantics — note the difference from Go

`Entity.start` / `Entity.end` are **UTF-16 code-unit** offsets (JS-native), whereas the Go version reports
**UTF-8 byte** offsets. The redacted text is identical; only the numeric offsets differ. If you need byte
offsets to match the Go contract, convert with `Buffer.byteLength(text.slice(0, start), "utf8")`.

---

## Layout

```
privacy-filter-ts/
├── package.json / tsconfig.json
├── rules/gitleaks.toml          gitleaks ruleset (shared with the Go version)
├── src/
│   ├── regex.ts                 RE2 wrapper: findAllIndex / findAllSubmatch / test
│   ├── types.ts                 Entity / Result / Span
│   ├── entropy.ts               Shannon entropy (per UTF-8 byte, matches Go)
│   ├── pii.ts                   structured PII
│   ├── secrets.ts               gitleaks + context + entropy
│   ├── filter.ts                Filter / mergeSpans / redact
│   ├── index.ts                 public exports
│   ├── http/handler.ts          HTTP handler (Node built-in http)
│   ├── grpc/server.ts           gRPC server (dynamic proto-loader)
│   └── cmd/                      http.ts / grpc.ts / server.ts entry points
├── proto/filter.proto           gRPC interface definition
├── scripts/golden.ts            golden-case runner
└── test/                        vitest suites + cases.json
```

---

## Build & test

```bash
npm install
npm run golden       # run the 20 golden cases (shared cases.json)
npm test             # vitest suite
npm run typecheck    # tsc --noEmit
npm run build        # emit dist/
```

---

## Usage

### 1. Core package (recommended for gateways)

```ts
import { Filter } from "privacy-filter";

// Create once at startup; reuse globally (Node is single-threaded, so it's inherently safe).
const f = Filter.create("rules/gitleaks.toml"); // pass "" to use built-in fallback rules

// Per request
const res = f.redact(userPrompt);
forwardToLLM(res.redacted); // forward the redacted text to the LLM
```

`Result`: `redacted`, `hit`, `count`, `entities` (each with `type`, `start`, `end`, `text`).

### 2. HTTP service

```bash
npm run start:http                   # default :8088
```

```bash
curl http://127.0.0.1:8088/health
curl -X POST http://127.0.0.1:8088/redact -H 'Content-Type: application/json' \
  -d '{"text":"我的邮箱是 a@b.com，密码是 Hunter2xyz"}'
# {"redacted":"我的邮箱是 [邮箱]，密码是 [密钥]","hit":true,"count":2,"entities":[...],"elapsed_ms":0.08}
```

Endpoints: `GET /health`, `POST /redact`, `POST /redact/batch` (`{"texts":[...]}`).

### 3. gRPC service

```bash
npm run start:grpc                   # default :8089
```

Service `filter.v1.PrivacyFilter`, methods `Redact` / `RedactBatch`, defined in `proto/filter.proto`.
The server loads the proto dynamically (no codegen step).

### Combined

```bash
npm start                            # HTTP :8088 + gRPC :8089, one shared Filter
```

### 4. File / stream redaction

Redact whole log files line-by-line, reusing `Filter.redact` as the per-line processor —
streaming (constant memory on GB-scale files), atomic write (temp file + rename), `AbortSignal`
cancellation, and GBK/GB2312 input via `iconv-lite`.

```ts
import { Filter, redactFile, redactStream } from "privacy-filter";

const f = Filter.create("rules/gitleaks.toml");

// File → file (atomic). Returns { lines, changedLines, entities, errors }.
const stats = await redactFile(f, "app.log", "app.masked.log");
const gbk = await redactFile(f, "in.log", "out.log", { encoding: "gbk" });

// Or stream-to-stream (e.g. stdin → stdout). Does not end the output stream.
await redactStream(f, process.stdin, process.stdout);
```

CLI:

```bash
npm run redact:file -- app.log app.masked.log          # utf8
npm run redact:file -- in.log out.log gbk              # gbk/gb2312
```

> Detection is identical to the in-memory `redact()` — so false-positive suppression (paths, UUIDs,
> git SHAs, business IDs) applies per line. JSON-key-based masking is not yet included.

---

## Configuration (environment variables)

| Variable | Default | Description |
|---|---|---|
| `PF_PORT` | `8088` | HTTP listen port |
| `PF_GRPC_PORT` | `8089` | gRPC listen port |
| `PF_GITLEAKS_TOML` | `rules/gitleaks.toml` | path to the gitleaks rules file |

---

## Notes

- All **221 gitleaks text rules compile natively** under RE2 with zero conversion (verified at load: `skipped = 0`).
- Behaviour is verified byte-for-byte against the Go version on the shared `cases.json` (redacted text,
  hit, count, entity types, entity texts all identical; only numeric offsets differ by design).
- The entropy fallback can mis-flag git SHAs, long base64 strings, etc. — tune the threshold or add an allowlist.

---

## Credits

Secondary development based on **[packyme/privacy-filter](https://github.com/packyme/privacy-filter)** —
the original Go implementation. This repository ports it to TypeScript; the detection design, the gitleaks
ruleset, and the golden test cases all come from upstream. Please refer to the original project for the
canonical design rationale.
