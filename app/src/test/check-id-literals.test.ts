import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { parseSync, Visitor } from "vite";
import checks from "../../../fixtures/checks.sample.json";

const CHECK_ID_LITERAL_CEILING = 60; // Lower as literals are removed.
// dev/refresh-demo.py exports the full built-in registry with `culprit --json checks`.
const checkIds = new Set(checks.map((check) => check.id));
const sourceFiles = new Bun.Glob("**/*.{ts,tsx,mts,cts,js,jsx,mjs,cjs}");
const excludedPaths = [
  "gen/**",
  "**/{test,tests,__tests__,fixtures,__fixtures__,demo,demos}/**",
  "**/*[._]{test,spec}.*",
  "**/*.{fixture,fixtures}.*",
  "**/{fixture,fixtures}.*",
  "lib/demo-*.*",
].map((pattern) => new Bun.Glob(pattern));

function isHandwrittenSource(path: string): boolean {
  return sourceFiles.match(path) && !excludedPaths.some((glob) => glob.match(path));
}

function checkIdLocations(path: string, source: string): string[] {
  const parsed = parseSync(path, source);
  if (parsed.errors.length) throw new Error(`${path}: ${parsed.errors.map((error) => error.message).join("\n")}`);
  const locations: string[] = [];
  function record(value: unknown, start: number) {
    if (typeof value !== "string" || !checkIds.has(value)) return;
    const lines = source.slice(0, start).split(/\r\n|[\r\n\u2028\u2029]/);
    locations.push(`app/src/${path}:${lines.length}:${lines.at(-1)!.length + 1} ${value}`);
  }
  new Visitor({
    Literal(node) { record(node.value, node.start); },
    TemplateLiteral(node) {
      if (!node.expressions.length) record(node.quasis[0]?.value.cooked, node.start);
    },
  }).visit(parsed.program);
  return locations;
}

function enforceCeiling(count: number, ceiling: number) {
  if (count > ceiling) throw new Error(`Found ${count} check-id literals (ceiling ${ceiling})`);
}

test("handwritten UI source stays within the check-id literal ceiling", () => {
  const root = join(import.meta.dir, "..");
  const paths = Array.from(sourceFiles.scanSync({ cwd: root, dot: true }), (path) => path.replaceAll("\\", "/"))
    .filter(isHandwrittenSource).sort();
  expect(paths, "expected handwritten source under app/src").not.toHaveLength(0);
  const locations = paths.flatMap((path) =>
    checkIdLocations(path, readFileSync(join(root, path), "utf8")));
  console.log([`UI check-id literals: ${locations.length} (ceiling ${CHECK_ID_LITERAL_CEILING})`, ...locations].join("\n"));
  enforceCeiling(locations.length, CHECK_ID_LITERAL_CEILING);
});

test("adding a check-id literal above the ceiling fails", () => {
  const path = "views/Example.tsx";
  const source = [
    '// "regression" is only a comment',
    'const subject = "regression:orders";',
    'const pattern = /"regression"/;',
    `const text = \`regression\${subject}\`;`,
    'const row = <Row check="regression" />;',
    "const ids = ['regression', `regression`];",
  ].join("\n");
  const before = checkIdLocations(path, source);
  expect(before).toEqual([
    "app/src/views/Example.tsx:5:24 regression",
    "app/src/views/Example.tsx:6:14 regression",
    "app/src/views/Example.tsx:6:28 regression",
  ]);
  enforceCeiling(before.length - 1, before.length);
  enforceCeiling(before.length, before.length);
  const after = checkIdLocations(path, `${source}\nif (finding.check === "regression") show(row);`);
  expect(() => enforceCeiling(after.length, before.length)).toThrow("Found 4 check-id literals (ceiling 3)");
});

test("only handwritten application source is scanned", () => {
  expect(isHandwrittenSource("views/Queries.tsx")).toBe(true);
  expect(isHandwrittenSource("lib/health.ts")).toBe(true);
  for (const path of [
    "gen/CheckInfo.ts", "test/data.ts", "views/Queries.test.tsx", "lib/health.spec.ts",
    "views/Queries_test.tsx", "lib/health_spec.ts", "views/__tests__/health.ts",
    "lib/fixtures/report.ts", "lib/demo-api.ts", "demo/report.ts",
    "views/queries.fixture.ts", "lib/fixtures.ts", "views/report.json",
  ]) expect(isHandwrittenSource(path), path).toBe(false);
});
