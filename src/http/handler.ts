// 把 Filter 包成 HTTP REST。复刻 Go 的 internal/httpapi。
// 用 Node 内置 http(对应 Go 的 net/http），不引第三方框架。
import type { IncomingMessage, ServerResponse } from "node:http";
import type { Filter } from "../filter.js";
import type { Result } from "../types.js";

interface RedactResponse extends Result {
  elapsed_ms: number;
}

function redactOne(f: Filter, text: string): RedactResponse {
  const t0 = performance.now();
  const res = f.redact(text);
  return { ...res, elapsed_ms: performance.now() - t0 };
}

function writeJSON(res: ServerResponse, status: number, v: unknown): void {
  // JSON.stringify 默认不转义 < > &（等价 Go 的 SetEscapeHTML(false)），中文原样输出。
  const body = JSON.stringify(v);
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
  res.end(body);
}

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

// createHandler 返回一个已实现 /health、/redact、/redact/batch 的请求处理函数。
export function createHandler(f: Filter) {
  return async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const method = req.method ?? "GET";
    const path = new URL(req.url ?? "/", "http://localhost").pathname;

    if (method === "GET" && path === "/health") {
      const { rules, skipped } = f.stats();
      writeJSON(res, 200, { status: "ok", gitleaks_rules: rules, skipped_rules: skipped });
      return;
    }

    if (method === "POST" && path === "/redact") {
      let req0: { text?: string };
      try {
        req0 = JSON.parse(await readBody(req));
      } catch {
        writeJSON(res, 400, { error: "invalid JSON body" });
        return;
      }
      writeJSON(res, 200, redactOne(f, req0.text ?? ""));
      return;
    }

    if (method === "POST" && path === "/redact/batch") {
      let req0: { texts?: string[] };
      try {
        req0 = JSON.parse(await readBody(req));
      } catch {
        writeJSON(res, 400, { error: "invalid JSON body" });
        return;
      }
      const out = (req0.texts ?? []).map((t) => redactOne(f, t));
      writeJSON(res, 200, out);
      return;
    }

    writeJSON(res, 404, { error: "not found" });
  };
}
