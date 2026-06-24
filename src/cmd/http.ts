// 单独的 HTTP 服务。逻辑全部在 src/http。复刻 Go 的 cmd/http。
import { createServer } from "node:http";
import { createHandler } from "../http/handler.js";
import { buildFilter, envOr, DEFAULT_TOML } from "./bootstrap.js";

const tomlPath = envOr("PF_GITLEAKS_TOML", DEFAULT_TOML);
const port = envOr("PF_PORT", "8088");

const f = buildFilter(tomlPath);
const handler = createHandler(f);

const server = createServer((req, res) => {
  handler(req, res).catch((err) => {
    console.error("handler error:", err);
    if (!res.headersSent) res.writeHead(500);
    res.end();
  });
});

server.listen(Number(port), () => console.log(`HTTP 监听 :${port}`));
