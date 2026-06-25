// 文件 / 流式脱敏。把核心 Filter.redact 当作行处理器，逐行流式处理大文件。
// 借鉴 Sensitive-Log-Cleaner 的工程外壳：流式 readline + 背压 + 可中止 + 原子写 + 编码。
// 检测引擎仍是 privacy-filter 的 Filter（RE2 + 误报抑制），不改检测逻辑。
import { createReadStream, createWriteStream, existsSync, renameSync, unlinkSync } from "node:fs";
import { createInterface } from "node:readline";
import { once } from "node:events";
import { finished } from "node:stream/promises";
import type { Readable, Writable } from "node:stream";

import iconv from "iconv-lite";

import type { Filter } from "../filter.js";

// 一次脱敏处理的统计。
export interface RedactStats {
  lines: number; // 总行数
  changedLines: number; // 发生脱敏的行数
  entities: number; // 命中实体总数
  errors: number; // 行级错误数（已 fail-closed 处理）
}

export interface RedactStreamOptions {
  signal?: AbortSignal; // 中止处理
}

export interface RedactFileOptions extends RedactStreamOptions {
  encoding?: string; // 输入/输出编码，默认 utf8；支持 gbk / gb2312（经 iconv-lite）
}

function makeAbortError(): Error {
  const e = new Error("脱敏处理已取消");
  e.name = "AbortError";
  return e;
}

/**
 * redactStream 逐行脱敏 input，写入 output。
 *
 * 契约：
 * - 逐行读取（兼容 \n 与 \r\n），每行经 Filter.redact 后写出，行尾统一为 \n。
 * - 背压安全：output.write 返回 false 时等待 drain。
 * - fail-closed：单行 redact 抛错则整行替换为 "***"，errors++，不中断整体。
 * - 不会 end(output)——是否关闭输出由调用方决定（便于管到 stdout 等）。
 */
export async function redactStream(
  f: Filter,
  input: Readable,
  output: Writable,
  opts: RedactStreamOptions = {},
): Promise<RedactStats> {
  const { signal } = opts;
  const stats: RedactStats = { lines: 0, changedLines: 0, entities: 0, errors: 0 };
  const rl = createInterface({ input, crlfDelay: Infinity });

  try {
    for await (const line of rl) {
      if (signal?.aborted) throw makeAbortError();
      stats.lines++;

      let outLine: string;
      try {
        const res = f.redact(line);
        outLine = res.redacted;
        if (res.hit) {
          stats.changedLines++;
          stats.entities += res.count;
        }
      } catch {
        stats.errors++;
        outLine = "***"; // fail-closed：宁可整行打码，也不漏敏感信息
      }

      if (!output.write(outLine + "\n")) {
        // 背压：等 drain；中止信号到来时 once 会抛 AbortError
        await once(output, "drain", signal ? { signal } : undefined);
      }
    }
  } finally {
    rl.close();
  }

  return stats;
}

/**
 * redactFile 脱敏单个文件，原子写入 outputPath。
 *
 * - 原子写：先写 outputPath.tmp.<pid>.<ts>，成功后 rename，失败清理临时文件。
 * - 编码：默认 utf8；encoding 为 gbk/gb2312 时经 iconv-lite 解码/编码。
 */
export async function redactFile(
  f: Filter,
  inputPath: string,
  outputPath: string,
  opts: RedactFileOptions = {},
): Promise<RedactStats> {
  const { signal, encoding = "utf8" } = opts;
  const enc = encoding.toLowerCase();
  const isUtf8 = enc === "utf8" || enc === "utf-8";
  const iconvEnc = enc === "gb2312" ? "gbk" : enc;

  if (!isUtf8 && !iconv.encodingExists(iconvEnc)) {
    throw new Error(`不支持的编码：${encoding}`);
  }

  const tmpPath = `${outputPath}.tmp.${process.pid}.${Date.now()}`;
  const fileWrite = createWriteStream(tmpPath);

  // 读侧：utf8 直接读字符串；其它编码经 iconv 解码成字符串流
  const readStream = createReadStream(inputPath);
  // iconv 的 decodeStream/encodeStream 在类型上是 NodeJS.ReadWriteStream，
  // 运行时即标准双工流，这里按 Readable/Writable 使用（cast 仅为类型对齐）。
  const input: Readable = isUtf8
    ? (readStream.setEncoding("utf8"), readStream)
    : (readStream.pipe(iconv.decodeStream(iconvEnc) as unknown as Writable) as unknown as Readable);

  // 写侧：utf8 直接写文件；其它编码经 iconv 编码后落盘
  let writer: Writable = fileWrite;
  if (!isUtf8) {
    const encoder = iconv.encodeStream(iconvEnc) as unknown as Writable;
    (encoder as unknown as Readable).pipe(fileWrite);
    writer = encoder;
  }

  // 全程监听所有相关流的 'error'。任一流出错（输出目录不存在、磁盘满、读失败等）
  // 立即把错误变成 rejection，与处理流程 race——否则未处理的 'error' 事件会崩掉
  // 宿主进程，而 finished() 又可能错过“已经发生过”的 error 而永久挂起。
  const streams = new Set<Readable | Writable>([readStream, input, writer, fileWrite]);
  let rejectOnError!: (e: Error) => void;
  const errorPromise = new Promise<never>((_, reject) => {
    rejectOnError = reject;
  });
  const onErr = (e: Error) => rejectOnError(e);
  for (const s of streams) s.on("error", onErr);

  const processing = (async (): Promise<RedactStats> => {
    const stats = await redactStream(f, input, writer, { signal });
    writer.end(); // 收尾：刷出全部数据
    await finished(fileWrite); // 等文件真正写完再 rename
    return stats;
  })();

  try {
    const stats = await Promise.race([processing, errorPromise]);
    renameSync(tmpPath, outputPath);
    return stats;
  } catch (err) {
    // 清理：销毁全部相关流（含 iconv decoder/encoder）+ 删临时文件
    try {
      for (const s of streams) s.destroy();
    } catch {
      /* ignore */
    }
    try {
      if (existsSync(tmpPath)) unlinkSync(tmpPath);
    } catch {
      /* ignore */
    }
    throw err as Error;
  } finally {
    // 吞掉被 race 抛弃的 processing promise 的 rejection，避免 unhandledRejection
    processing.catch(() => {});
    for (const s of streams) s.removeListener("error", onErr);
  }
}
