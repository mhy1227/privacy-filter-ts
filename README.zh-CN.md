# Privacy Filter（TypeScript 版）

[English](README.md) | **简体中文**

在文本进入 LLM 前，过滤掉其中的敏感数据（PII / 密钥）。

> **本项目是 [packyme/privacy-filter](https://github.com/packyme/privacy-filter)（Go 原版）的 TypeScript 二次开发版本。**
> 在原 Go 项目基础上转写为 TypeScript，行为与 Go 版**逐字对拍一致**。所有检测逻辑与 gitleaks 规则集均源自上游原项目。

使用 **RE2 引擎**（通过 `re2` 包）——与 Go 的 `regexp` 同一个引擎，因此保留线性时间匹配、
无灾难性回溯（ReDoS），且全部 gitleaks 规则原生编译。

---

## 三种用法

1. **核心包**：`import { Filter } from "privacy-filter"` 直接接进网关——脱敏只是一次方法调用，无网络跳。
2. **HTTP 服务**：`src/cmd/http.ts`，REST 接口。
3. **gRPC 服务**：`src/cmd/grpc.ts`，接口见 `proto/filter.proto`。

后两者只是核心包的薄封装。

---

## 两层检测

| 层 | 覆盖 | 技术 |
|---|---|---|
| 结构化 PII | 邮箱、手机号、身份证、银行卡（Luhn 校验）、IP | 正则 |
| 密钥 / 凭证 | API key、token、私钥、藏在句子里的口令、未知高熵串 | gitleaks 规则集（关键词预筛）+ 上下文正则 + 香农熵兜底 |

每层产出 `{start, end, label}` 区间 → 合并去重叠 → 单遍重建文本。
占位符是**类型化且不可逆**的：`[邮箱]`、`[电话]`、`[身份证]`、`[银行卡]`、`[IP]`、`[密钥]`。

> 不做人名 / 地名 / 机构名识别——那需要 NER 模型，按需求已移除。
> 高风险身份数据（身份证、银行卡、密钥）由正则全覆盖。

> **相对 Go 原版的增强**：额外支持结构化日志的 JSON 键值脱敏——锚定 `"敏感键":"值"`
> 形态（如 `{"password":"x"}`、`2026 INFO {"token":"x"}` 带前缀的日志行），只掩 value、
> 保留 JSON 结构；键名已明确表示敏感，故不走熵门槛。Go 版无此层（此处与 Go 行为有意分歧）。

---

## 为什么用 RE2（而非原生 `RegExp`）

gitleaks 规则集（222 条；221 条有文本正则，1 条仅匹配路径）是为 RE2 编写的。原生 JS `RegExp` 是
**回溯**引擎，与 RE2 有两处关键差异：

- **无线性时间保证** → 对抗性输入下部分规则可能灾难性回溯（ReDoS）。
- **不支持内联 `(?i)` 标志，`\z` 会静默退化成字面量 `z`** → 148 条需转换，4 条会静默出错。

用 `re2` 一举绕开：**221 条文本规则零转换全部编译通过**，线性时间 / 无 ReDoS 保证完整保留。
代价是它是原生扩展（不能在浏览器 / 边缘运行时跑）。若需浏览器/边缘版本，纯 `RegExp` 路线配一个规则
转换器也可行——见移植说明。

### 偏移量语义——注意与 Go 的差异

`Entity.start` / `Entity.end` 是 **UTF-16 码元**偏移（JS 原生），而 Go 版报告的是 **UTF-8 字节**偏移。
脱敏后文本完全一致，仅数值口径不同。若需与 Go 契约对齐字节偏移，用
`Buffer.byteLength(text.slice(0, start), "utf8")` 转换。

---

## 目录结构

```
privacy-filter-ts/
├── package.json / tsconfig.json
├── rules/gitleaks.toml          gitleaks 规则集（与 Go 版共享同一份）
├── src/
│   ├── regex.ts                 RE2 封装：findAllIndex / findAllSubmatch / test
│   ├── types.ts                 Entity / Result / Span
│   ├── entropy.ts               香农熵（按 UTF-8 字节，对齐 Go）
│   ├── pii.ts                   结构化 PII
│   ├── secrets.ts               gitleaks + 上下文 + 熵
│   ├── filter.ts                Filter / mergeSpans / redact
│   ├── index.ts                 公开导出
│   ├── http/handler.ts          HTTP 处理器（Node 内置 http）
│   ├── grpc/server.ts           gRPC 服务（动态 proto-loader）
│   └── cmd/                      http.ts / grpc.ts / server.ts 入口
├── proto/filter.proto           gRPC 接口定义
├── scripts/golden.ts            黄金用例 runner
└── test/                        vitest 用例 + cases.json
```

---

## 构建与测试

```bash
npm install
npm run golden       # 跑 20 条黄金用例（共享 cases.json）
npm test             # vitest 套件
npm run typecheck    # tsc --noEmit
npm run build        # 产出 dist/
```

---

## 使用

### 1. 核心包（网关推荐）

```ts
import { Filter } from "privacy-filter";

// 启动时创建一次，全局复用（Node 单线程，天然安全）。
const f = Filter.create("rules/gitleaks.toml"); // 传 "" 则用内置兜底规则

// 每个请求
const res = f.redact(userPrompt);
forwardToLLM(res.redacted); // 把脱敏后的文本转发给 LLM
```

`Result`：`redacted`、`hit`、`count`、`entities`（每项含 `type`、`start`、`end`、`text`）。

### 2. HTTP 服务

```bash
npm run start:http                   # 默认 :8088
```

```bash
curl http://127.0.0.1:8088/health
curl -X POST http://127.0.0.1:8088/redact -H 'Content-Type: application/json' \
  -d '{"text":"我的邮箱是 a@b.com，密码是 Hunter2xyz"}'
# {"redacted":"我的邮箱是 [邮箱]，密码是 [密钥]","hit":true,"count":2,"entities":[...],"elapsed_ms":0.08}
```

端点：`GET /health`、`POST /redact`、`POST /redact/batch`（`{"texts":[...]}`）。

### 3. gRPC 服务

```bash
npm run start:grpc                   # 默认 :8089
```

服务 `filter.v1.PrivacyFilter`，方法 `Redact` / `RedactBatch`，定义见 `proto/filter.proto`。
服务端动态加载 proto（无 codegen 步骤）。

### 合并运行

```bash
npm start                            # HTTP :8088 + gRPC :8089，共享同一个 Filter
```

### 4. 文件 / 流式脱敏

把整个日志文件逐行脱敏，行处理器复用 `Filter.redact`——流式（GB 级文件内存恒定）、
原子写（临时文件 + rename）、`AbortSignal` 可中止、经 `iconv-lite` 支持 GBK/GB2312 输入。

```ts
import { Filter, redactFile, redactStream } from "privacy-filter";

const f = Filter.create("rules/gitleaks.toml");

// 文件 → 文件（原子写）。返回 { lines, changedLines, entities, errors }。
const stats = await redactFile(f, "app.log", "app.masked.log");
const gbk = await redactFile(f, "in.log", "out.log", { encoding: "gbk" });

// 或流到流（如 stdin → stdout）。不会关闭输出流。
await redactStream(f, process.stdin, process.stdout);
```

CLI：

```bash
npm run redact:file -- app.log app.masked.log          # utf8
npm run redact:file -- in.log out.log gbk              # gbk/gb2312
```

> 检测与内存版 `redact()` 完全一致——因此误报抑制（路径、UUID、git SHA、业务 ID）逐行生效。
> JSON 结构化日志按键名脱敏暂未包含（阶段 2 补）。

---

## 配置（环境变量）

| 变量 | 默认 | 说明 |
|---|---|---|
| `PF_PORT` | `8088` | HTTP 监听端口 |
| `PF_GRPC_PORT` | `8089` | gRPC 监听端口 |
| `PF_GITLEAKS_TOML` | `rules/gitleaks.toml` | gitleaks 规则文件路径 |

---

## 说明

- **221 条 gitleaks 文本规则在 RE2 下零转换全部原生编译**（加载时验证：`skipped = 0`）。
- 行为已与 Go 版在共享 `cases.json` 上**逐字对拍**（redacted 文本、hit、count、实体类型、实体文本全同，
  仅数值偏移按设计不同）。
- 熵兜底可能误伤 git SHA、长 base64 串等——调阈值或加白名单。

---

## 致谢

本项目基于 **[packyme/privacy-filter](https://github.com/packyme/privacy-filter)**（Go 原版）二次开发，
将其转写为 TypeScript。检测设计、gitleaks 规则集、黄金测试用例均来自上游原项目，设计理念请以原项目为准。
