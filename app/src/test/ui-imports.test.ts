import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join, posix } from "node:path";
import { root, sourcePaths } from "./ui-sources";

/** The desktop and both browser packages. Test fixtures and generated type declarations do not run at startup. */
function runtimeSource(file: string): boolean {
  return /^(app|packages\/[^/]+)\/src\//.test(file)
    && !/(?:\/gen\/|\/tests?\/|\/__tests__\/|\.(?:test|spec|d)\.[cm]?tsx?$)/.test(file);
}

function moduleFile(from: string, specifier: string, sources: Set<string>) {
  if (specifier === "@culpritsql/archive-client") return "packages/culprit-archive-client/src/index.ts";
  if (specifier === "@culpritsql/plan-viewer") return "packages/culprit-plan-viewer/src/index.ts";
  if (specifier === "@culpritsql/plans") return "packages/culprit-wasm/src/index.ts";
  if (!specifier.startsWith(".")) return;
  const base = posix.join(posix.dirname(from), specifier).replace(/\.[cm]?js$/, "");
  return ["", ".ts", ".tsx", ".mts", ".cts", "/index.ts", "/index.tsx"]
    .map((extension) => base + extension).find((file) => sources.has(file));
}

// Transpile first so even an ordinary import used exclusively in a type position is erased.
function dependencies(file: string, code: string, sources: Set<string>) {
  const js = new Bun.Transpiler({ loader: file.endsWith("x") ? "tsx" : "ts", trimUnusedImports: true }).transformSync(code);
  const imports = new Bun.Transpiler({ loader: "js" }).scanImports(js);
  return imports.flatMap(({ path, kind }) => {
    if (kind !== "import-statement" && kind !== "require-call") return [];
    const target = moduleFile(file, path, sources);
    return target && sources.has(target) ? [target] : [];
  });
}

function cycles(graph: Map<string, string[]>): string[][] {
  const done = new Set<string>();
  const stack: string[] = [];
  const found: string[][] = [];
  function visit(file: string) {
    if (done.has(file)) return;
    const start = stack.indexOf(file);
    if (start >= 0) {
      found.push([...stack.slice(start), file]);
      return;
    }
    stack.push(file);
    for (const target of graph.get(file) ?? []) visit(target);
    stack.pop();
    done.add(file);
  }
  for (const file of graph.keys()) visit(file);
  return found;
}

test("the cycle check follows value re-exports, excluding type-only and lazy edges", () => {
  const sources = new Set(["a.ts", "b.ts", "c.ts"]);
  const scan = (from: string, code: string) => dependencies(from, code, sources);
  const graph = new Map([
    ["a.ts", scan("a.ts", 'export { b } from "./b.js"')],
    ["b.ts", scan("b.ts", 'import { C } from "./c"; export type T = C; export const b = () => import("./a")')],
  ]);
  expect(graph.get("a.ts")).toEqual(["b.ts"]);
  expect(graph.get("b.ts")).toEqual([]);
  expect(cycles(graph)).toEqual([]);
  graph.set("b.ts", scan("b.ts", 'import "./a"; export const b = 1'));
  expect(cycles(graph)).toEqual([["a.ts", "b.ts", "a.ts"]]);
});

test("desktop and portable browser modules have no synchronous import cycles", () => {
  const sources = new Set(sourcePaths().filter(runtimeSource));
  expect(sources.has("app/src/main.tsx")).toBe(true);
  const graph = new Map<string, string[]>();
  for (const file of sources) {
    graph.set(file, dependencies(file, readFileSync(join(root, file), "utf8"), sources));
  }
  expect(cycles(graph)).toEqual([]);
});
