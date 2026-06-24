// 单进程同时跑 HTTP 和 gRPC，共享同一个 Filter（规则只编译一份）。
// 复刻 Go 的 cmd/server，含优雅退出。
import { createServer } from "node:http";
import { ServerCredentials } from "@grpc/grpc-js";

import { createHandler } from "../http/handler.js";
import { createGrpcServer } from "../grpc/server.js";
import { buildFilter, envOr, DEFAULT_TOML } from "./bootstrap.js";

const tomlPath = envOr("PF_GITLEAKS_TOML", DEFAULT_TOML);
const httpPort = envOr("PF_PORT", "8088");
const grpcPort = envOr("PF_GRPC_PORT", "8089");

const f = buildFilter(tomlPath);

// --- gRPC ---
const grpcServer = createGrpcServer(f);
grpcServer.bindAsync(`0.0.0.0:${grpcPort}`, ServerCredentials.createInsecure(), (err) => {
  if (err) {
    console.error(`gRPC 监听 :${grpcPort} 失败：${err.message}`);
    process.exit(1);
  }
  console.log(`gRPC 监听 :${grpcPort}`);
});

// --- HTTP ---
const handler = createHandler(f);
const httpServer = createServer((req, res) => {
  handler(req, res).catch((e) => {
    console.error("handler error:", e);
    if (!res.headersSent) res.writeHead(500);
    res.end();
  });
});
httpServer.listen(Number(httpPort), () => console.log(`HTTP 监听 :${httpPort}`));

// --- 优雅退出 ---
function shutdown(sig: string): void {
  console.log(`收到 ${sig}，正在退出……`);
  httpServer.close();
  grpcServer.tryShutdown(() => process.exit(0));
  setTimeout(() => process.exit(0), 5000).unref();
}
process.on("SIGINT", () => shutdown("SIGINT"));
process.on("SIGTERM", () => shutdown("SIGTERM"));
