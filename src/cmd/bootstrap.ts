// cmd 共用：环境变量读取 + 带兜底的 Filter 构建。复刻 Go 各 main 的公共逻辑。
import { Filter } from "../filter.js";

export function envOr(key: string, def: string): string {
  const v = process.env[key];
  return v && v !== "" ? v : def;
}

// buildFilter 优先用 gitleaks.toml；解析失败则退回内置兜底规则（对齐 Go main 行为）。
export function buildFilter(tomlPath: string): Filter {
  let f: Filter;
  try {
    f = Filter.create(tomlPath);
  } catch (err) {
    console.error(`加载 ${tomlPath} 失败：${(err as Error).message} —— 改用内置规则`);
    f = Filter.create("");
  }
  const { rules, skipped } = f.stats();
  console.log(`就绪：gitleaks 规则 ${rules} 条（跳过 ${skipped} 条不兼容）`);
  return f;
}

export const DEFAULT_TOML = "rules/gitleaks.toml";
