// 单独的 gRPC 服务。逻辑全部在 src/grpc。复刻 Go 的 cmd/grpc。
import { ServerCredentials } from "@grpc/grpc-js";
import { createGrpcServer } from "../grpc/server.js";
import { buildFilter, envOr, DEFAULT_TOML } from "./bootstrap.js";

const tomlPath = envOr("PF_GITLEAKS_TOML", DEFAULT_TOML);
const port = envOr("PF_GRPC_PORT", "8089");

const f = buildFilter(tomlPath);
const server = createGrpcServer(f);

server.bindAsync(`0.0.0.0:${port}`, ServerCredentials.createInsecure(), (err) => {
  if (err) {
    console.error(`gRPC 监听 :${port} 失败：${err.message}`);
    process.exit(1);
  }
  console.log(`gRPC 监听 :${port}`);
});
