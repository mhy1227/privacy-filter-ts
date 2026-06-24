// shannonEntropy 按 UTF-8 字节计算香农熵（bits/byte），与 Go 版逐字节一致。
// 高熵 token 都是 ASCII，字节==码元；对含 CJK 的上下文 value 也按字节对齐 Go。
export function shannonEntropy(s: string): number {
  if (s.length === 0) return 0;
  const bytes = Buffer.from(s, "utf8");
  const freq = new Array<number>(256).fill(0);
  for (const b of bytes) freq[b]++;
  const n = bytes.length;
  let ent = 0;
  for (const c of freq) {
    if (c > 0) {
      const p = c / n;
      ent -= p * Math.log2(p);
    }
  }
  return ent;
}
