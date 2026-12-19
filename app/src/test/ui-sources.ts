import { existsSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

export const root = fileURLToPath(new URL("../../../", import.meta.url));

/** Include untracked source when reviewing a new module and skip deleted paths in the index. */
export function sourcePaths(): string[] {
  const files = Bun.spawnSync(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "*.ts", "*.tsx", "*.mts", "*.cts"], { cwd: root });
  if (files.exitCode !== 0) throw new Error(files.stderr.toString());
  return [...new Set(files.stdout.toString().split("\0"))]
    .filter((file) => file && existsSync(join(root, file)))
    .sort();
}
