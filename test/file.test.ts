import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { Readable, Writable } from "node:stream";
import { mkdtempSync, rmSync, writeFileSync, readFileSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

import iconv from "iconv-lite";

import { Filter, redactStream, redactFile } from "../src/index.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const f = Filter.create(join(root, "rules", "gitleaks.toml"));

// 收集 Writable 写入的文本
function collector() {
  const chunks: string[] = [];
  const w = new Writable({
    write(chunk, _enc, cb) {
      chunks.push(chunk.toString());
      cb();
    },
  });
  return {
    w,
    get text() {
      return chunks.join("");
    },
  };
}

let dir: string;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), "pf-file-"));
});
afterAll(() => {
  rmSync(dir, { recursive: true, force: true });
});

describe("redactStream", () => {
  it("逐行脱敏，统计正确，行尾统一为 \\n", async () => {
    const input = Readable.from([
      "邮箱 a@b.com\ntoken=aB3xK9pLmN2qR7sT5vW1zYQwErTyUiOp\n普通日志行\n",
    ]);
    const c = collector();
    const stats = await redactStream(f, input, c.w);
    expect(c.text).toBe("邮箱 [邮箱]\n[密钥]\n普通日志行\n");
    expect(stats).toEqual({ lines: 3, changedLines: 2, entities: 2, errors: 0 });
  });

  it("兼容 \\r\\n 换行", async () => {
    const input = Readable.from(["a@b.com\r\n第二行\r\n"]);
    const c = collector();
    const stats = await redactStream(f, input, c.w);
    expect(c.text).toBe("[邮箱]\n第二行\n");
    expect(stats.lines).toBe(2);
  });

  it("已中止的 signal 直接拒绝", async () => {
    const input = Readable.from(["x\n".repeat(100)]);
    const c = collector();
    const ac = new AbortController();
    ac.abort();
    await expect(redactStream(f, input, c.w, { signal: ac.signal })).rejects.toThrow(/取消/);
  });
});

describe("redactFile", () => {
  it("utf8 文件原子写，内容与统计正确", async () => {
    const inPath = join(dir, "in.log");
    const outPath = join(dir, "out.log");
    writeFileSync(inPath, "邮箱 a@b.com\ntoken=aB3xK9pLmN2qR7sT5vW1zYQwErTyUiOp\nok\n", "utf8");

    const stats = await redactFile(f, inPath, outPath);
    expect(readFileSync(outPath, "utf8")).toBe("邮箱 [邮箱]\n[密钥]\nok\n");
    expect(stats).toEqual({ lines: 3, changedLines: 2, entities: 2, errors: 0 });
  });

  it("gbk 编码往返", async () => {
    const inPath = join(dir, "in-gbk.log");
    const outPath = join(dir, "out-gbk.log");
    writeFileSync(inPath, iconv.encode("用户 a@b.com 登录\n密码是 Hunter2xyz\n", "gbk"));

    const stats = await redactFile(f, inPath, outPath, { encoding: "gbk" });
    const decoded = iconv.decode(readFileSync(outPath), "gbk");
    expect(decoded).toBe("用户 [邮箱] 登录\n密码是 [密钥]\n");
    expect(stats.changedLines).toBe(2);
  });
});

describe("redactFile 错误处理（不崩溃 / 不挂起 / 不留垃圾）", () => {
  it("输入文件不存在 → reject", async () => {
    await expect(redactFile(f, join(dir, "nope.log"), join(dir, "eo.log"))).rejects.toThrow();
  });

  it("输出目录不存在 → reject（曾经会崩进程）", async () => {
    const inPath = join(dir, "e-in.log");
    writeFileSync(inPath, "a@b.com\n", "utf8");
    await expect(redactFile(f, inPath, join(dir, "no-dir", "o.log"))).rejects.toThrow();
  });

  it("不支持的编码 → reject", async () => {
    const inPath = join(dir, "e-in2.log");
    writeFileSync(inPath, "a@b.com\n", "utf8");
    await expect(
      redactFile(f, inPath, join(dir, "eo2.log"), { encoding: "no-such-enc" }),
    ).rejects.toThrow();
  });

  it("失败后不留临时文件", async () => {
    const inPath = join(dir, "e-in3.log");
    writeFileSync(inPath, "a@b.com\n", "utf8");
    const before = readdirSync(dir).filter((x) => x.includes(".tmp.")).length;
    await redactFile(f, inPath, join(dir, "no-dir2", "o.log")).catch(() => {});
    const after = readdirSync(dir).filter((x) => x.includes(".tmp.")).length;
    expect(after).toBe(before);
  });
});
