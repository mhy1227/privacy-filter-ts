// 把 Filter 包成 gRPC 服务。复刻 Go 的 internal/grpcapi。
// 用 @grpc/proto-loader 动态加载 proto/filter.proto（免 codegen）。
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import * as grpc from "@grpc/grpc-js";
import * as protoLoader from "@grpc/proto-loader";

import type { Filter } from "../filter.js";
import type { Result } from "../types.js";

const here = dirname(fileURLToPath(import.meta.url));
// 运行态目录: src/grpc 或 dist/grpc → proto 在工程根 proto/ 下。
const PROTO_PATH = join(here, "..", "..", "proto", "filter.proto");

function loadService(): grpc.ServiceDefinition {
  const pkgDef = protoLoader.loadSync(PROTO_PATH, {
    keepCase: true,
    longs: String,
    enums: String,
    defaults: true,
    oneofs: true,
  });
  const proto = grpc.loadPackageDefinition(pkgDef) as unknown as {
    filter: { v1: { PrivacyFilter: grpc.ServiceClientConstructor } };
  };
  return proto.filter.v1.PrivacyFilter.service;
}

// toProto 把 filter.Result 转成 gRPC 响应（含耗时）。
function toProto(res: Result, t0: number) {
  return {
    redacted: res.redacted,
    hit: res.hit,
    count: res.count,
    entities: res.entities.map((e) => ({
      type: e.type,
      start: e.start,
      end: e.end,
      text: e.text,
    })),
    elapsed_ms: performance.now() - t0,
  };
}

function makeImpl(f: Filter): grpc.UntypedServiceImplementation {
  return {
    Redact(call: grpc.ServerUnaryCall<{ text?: string }, unknown>, cb: grpc.sendUnaryData<unknown>) {
      const t0 = performance.now();
      cb(null, toProto(f.redact(call.request.text ?? ""), t0));
    },
    RedactBatch(
      call: grpc.ServerUnaryCall<{ texts?: string[] }, unknown>,
      cb: grpc.sendUnaryData<unknown>,
    ) {
      const results = (call.request.texts ?? []).map((t) => {
        const t0 = performance.now();
        return toProto(f.redact(t), t0);
      });
      cb(null, { results });
    },
  };
}

// createGrpcServer 创建并注册一个 gRPC server（未绑定端口）。
export function createGrpcServer(f: Filter): grpc.Server {
  const server = new grpc.Server();
  server.addService(loadService(), makeImpl(f));
  return server;
}
