import { describe, it, expect } from "vitest";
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

describe("黄金用例（与 Go 同一份 cases.json）", () => {
  it("加载全部 gitleaks 规则，零跳过", () => {
    const { rules, skipped } = f.stats();
    expect(rules).toBeGreaterThan(200);
    expect(skipped).toBe(0);
  });

  it.each(cases)("#$id $desc → hit=$expect_hit", (c) => {
    expect(f.redact(c.input).hit).toBe(c.expect_hit);
  });
});
