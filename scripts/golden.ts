// 黄金对拍：用 Go 工程同一份 cases.json，逐条比对 hit 是否与 expect_hit 一致。
// 这是保证 TS 版与 Go 版“神似”的关卡。
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

import { Filter } from "../src/index.js";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..");

interface Case {
  id: number;
  desc: string;
  input: string;
  expect_hit: boolean;
}

const cases: Case[] = JSON.parse(readFileSync(join(root, "test", "cases.json"), "utf8"));
const f = Filter.create(join(root, "rules", "gitleaks.toml"));

const { rules, skipped } = f.stats();
console.log(`已加载 gitleaks 规则 ${rules} 条（跳过 ${skipped} 条不兼容）\n`);

let pass = 0;
const failures: string[] = [];
for (const c of cases) {
  const res = f.redact(c.input);
  const ok = res.hit === c.expect_hit;
  if (ok) {
    pass++;
  } else {
    failures.push(
      `  ✗ #${c.id} ${c.desc}\n` +
        `      input:    ${JSON.stringify(c.input)}\n` +
        `      expect_hit=${c.expect_hit}  got hit=${res.hit}\n` +
        `      redacted: ${JSON.stringify(res.redacted)}\n` +
        `      entities: ${JSON.stringify(res.entities)}`,
    );
  }
}

console.log(`通过 ${pass}/${cases.length}`);
if (failures.length) {
  console.log("\n失败用例：");
  console.log(failures.join("\n"));
  process.exit(1);
}
console.log("✓ 全部通过");
