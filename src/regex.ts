// RE2 封装：用 RE2 引擎复刻 Go regexp 的 FindAll* 语义。
// RE2 = 线性时间、无回溯（无 ReDoS）、原生支持 (?i) 内联标志，
// 与 Go 用的是同一个引擎，因此 222 条 gitleaks 规则零转换可用。
//
// 注意：偏移量是 UTF-16 码元（与 JS 字符串索引一致），不是 Go 的 UTF-8 字节。
// 内部完全自洽，脱敏输出与 Go 一致；仅对外暴露的 Entity.start/end 数值口径不同。
import RE2 from "re2";

export { RE2 };

export type Range = [number, number];

// compile 用 'g' 标志编译（FindAll 需要）。needIndices 时附加 'd'（拿捕获组偏移）。
export function compile(pattern: string, opts: { indices?: boolean } = {}): RE2 {
  return new RE2(pattern, opts.indices ? "gd" : "g");
}

// compileTest 编译一个只用于 .test() 的正则（无 'g'，避免 lastIndex 状态）。
export function compileTest(pattern: string): RE2 {
  return new RE2(pattern);
}

// findAllIndex ≈ Go regexp.FindAllStringIndex：返回所有整体匹配的 [start,end]。
export function findAllIndex(re: RE2, text: string): Range[] {
  re.lastIndex = 0;
  const out: Range[] = [];
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    out.push([m.index, m.index + m[0].length]);
    if (m[0] === "") re.lastIndex++; // 防空匹配死循环
  }
  re.lastIndex = 0;
  return out;
}

// findAllSubmatch ≈ Go regexp.FindAllStringSubmatchIndex：
// 每个匹配返回 indices 数组，[0]=整体，[g]=第 g 组的 [start,end]（未匹配为 undefined）。
// 要求 re 用 compile(..., {indices:true}) 编译。
export function findAllSubmatch(re: RE2, text: string): Array<Array<Range | undefined>> {
  re.lastIndex = 0;
  const out: Array<Array<Range | undefined>> = [];
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    const idx = m.indices as Array<Range | undefined> | undefined;
    out.push(idx ?? [[m.index, m.index + m[0].length]]);
    if (m[0] === "") re.lastIndex++;
  }
  re.lastIndex = 0;
  return out;
}

// test ≈ Go regexp.MatchString。对带 'g' 的正则重置 lastIndex 以保证无状态。
export function test(re: RE2, s: string): boolean {
  re.lastIndex = 0;
  const r = re.test(s);
  re.lastIndex = 0;
  return r;
}
