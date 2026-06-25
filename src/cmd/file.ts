// 文件脱敏 CLI：把一个日志文件逐行脱敏后写到新文件。
// 用法: tsx src/cmd/file.ts <输入文件> <输出文件> [编码=utf8|gbk|gb2312]
import { redactFile } from "../file/redact-file.js";
import { buildFilter, envOr, DEFAULT_TOML } from "./bootstrap.js";

const inPath = process.argv[2];
const outPath = process.argv[3];
const encoding = process.argv[4]; // 可选

if (!inPath || !outPath) {
  console.error("用法: redact-file <输入文件> <输出文件> [编码=utf8|gbk|gb2312]");
  process.exit(1);
}

const f = buildFilter(envOr("PF_GITLEAKS_TOML", DEFAULT_TOML));

const t0 = performance.now();
try {
  const stats = await redactFile(f, inPath, outPath, encoding ? { encoding } : {});
  const ms = (performance.now() - t0).toFixed(1);
  console.log(`完成：${inPath} → ${outPath}`);
  console.log(
    `行数 ${stats.lines} | 脱敏行 ${stats.changedLines} | 命中实体 ${stats.entities} | 错误 ${stats.errors} | ${ms}ms`,
  );
} catch (err) {
  console.error(`处理失败：${(err as Error).message}`);
  process.exit(1);
}
