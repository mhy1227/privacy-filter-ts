import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { Filter } from "../src/index.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const f = Filter.create(join(root, "rules", "gitleaks.toml"));

const samples = [
  "我的邮箱是 a@b.com，密码是 Hunter2xyz",
  "token=aB3xK9pLmN2qR7sT5vW1zYQwErTyUiOp",
  "api_key = aB3xK9pLmN2qR7sT5vW1zYQwErTyUiOp",
  "Authorization: Bearer abcDEF1234567890/xyzABC4567890==",
  "联系电话 13800138000，身份证 11010519491231002X",
  "服务器 ip 是 192.168.1.100，AWS key: AKIAIOSFODNN7EXAMPLE",
  "卡号 4111111111111111 请保密",
  // 应当不脱的：路径 / UUID / git SHA / 模板变量
  "order_id=aB3xK9pLmN2qR7sT5vW1zY 和 trace_id=550e8400-e29b-41d4-a716-446655440000",
];

for (const s of samples) {
  const r = f.redact(s);
  console.log(`输入: ${s}`);
  console.log(`脱敏: ${r.redacted}`);
  console.log(`命中: ${r.hit}  数量: ${r.count}  类型: ${r.entities.map((e) => e.type).join(",") || "—"}`);
  console.log("");
}
