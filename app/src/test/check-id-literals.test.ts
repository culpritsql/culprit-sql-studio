import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { type ESTree, parseSync, Visitor } from "vite";
import checks from "../../../fixtures/checks.sample.json";
import type { FindingFacts } from "../gen/FindingFacts";

const CHECK_ID_LITERAL_CEILING = 0;
const root = join(import.meta.dir, "..");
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

// A literal in a direct comparison or case on a finding fact is the role's wire value.
const roleFields: ReadonlySet<string> = new Set<keyof FindingFacts>(["cause", "refine_role", "signal_slot"]);

function isFindingRole(expression: ESTree.Node): boolean {
  const member = expression.type === "ChainExpression" ? expression.expression : expression;
  return member.type === "MemberExpression" && !member.computed &&
    member.property.type === "Identifier" && roleFields.has(member.property.name) &&
    member.object.type === "MemberExpression" && !member.object.computed &&
    member.object.property.type === "Identifier" && member.object.property.name === "facts";
}

function declarationOf(node: ESTree.Node): ESTree.Node | null {
  return node.type === "ExportNamedDeclaration" ? node.declaration : node;
}

function literalText(node: ESTree.Node | null | undefined): string | undefined {
  return node?.type === "Literal" && typeof node.value === "string" ? node.value : undefined;
}

function propertyName(node: ESTree.Node): string | undefined {
  return node.type === "Identifier" ? node.name : literalText(node);
}

function typeName(node: ESTree.Node): string | undefined {
  return node.type === "TSTypeReference" && node.typeName.type === "Identifier" ? node.typeName.name : undefined;
}

function catalogDiscriminants(path: string, imported: string, field: string | undefined): string[] {
  const parsed = parseSync(path, readFileSync(path, "utf8"));
  const declaration = parsed.program.body.map(declarationOf).find((node) =>
    node?.type === "TSTypeAliasDeclaration" && node.id.name === imported);
  if (declaration?.type !== "TSTypeAliasDeclaration") return [];
  const alias = declaration.typeAnnotation;
  const arms = alias.type === "TSUnionType" ? alias.types : [alias];
  const values = arms.map((arm) => {
    if (field === undefined) return arm.type === "TSLiteralType" ? literalText(arm.literal) : undefined;
    if (arm.type !== "TSTypeLiteral") return undefined;
    const tag = arm.members.find((member) => member.type === "TSPropertySignature" &&
      !member.computed && !member.optional && propertyName(member.key) === field);
    if (tag?.type !== "TSPropertySignature") return undefined;
    const type = tag.typeAnnotation?.typeAnnotation;
    return type?.type === "TSLiteralType" ? literalText(type.literal) : undefined;
  });
  return values.every((value) => value !== undefined) ? values : [];
}

// Only an individually declared `const` bound with `satisfies` can name a different catalog's
// discriminator. Casts, open string aliases and declarations of check-ID sets stay in the census.
function catalogLiterals(path: string, program: ESTree.Program): Set<number> {
  const generated = new Map<string, { path: string; imported: string }>();
  const methods = new Map<string, Set<string>>();
  const declarations = program.body.map(declarationOf);
  for (const node of declarations) {
    if (node?.type === "ImportDeclaration" && node.importKind === "type") {
      const source = literalText(node.source);
      if (!source?.startsWith(".")) continue;
      const full = resolve(root, dirname(path), source);
      if (!/^[\w-]+$/.test(relative(join(root, "gen"), full))) continue;
      for (const specifier of node.specifiers) {
        if (specifier.type === "ImportSpecifier" && specifier.imported.type === "Identifier") {
          generated.set(specifier.local.name, { path: full + ".ts", imported: specifier.imported.name });
        }
      }
    } else if (node?.type === "TSInterfaceDeclaration") {
      const keys = node.body.body.flatMap((member) => member.type === "TSMethodSignature" &&
        !member.computed && member.key.type === "Identifier" ? [member.key.name] : []);
      methods.set(node.id.name, new Set(keys));
    }
  }
  const starts = new Set<number>();
  for (const node of declarations) {
    if (node?.type !== "VariableDeclaration" || node.kind !== "const") continue;
    for (const { init } of node.declarations) {
      if (init?.type !== "TSSatisfiesExpression") continue;
      const value = literalText(init.expression);
      if (value === undefined || !checkIds.has(value)) continue;
      const type = init.typeAnnotation;
      if (type.type === "TSTypeOperator" && type.operator === "keyof") {
        if (methods.get(typeName(type.typeAnnotation) ?? "")?.has(value)) starts.add(init.expression.start);
        continue;
      }
      const field = type.type === "TSIndexedAccessType" && type.indexType.type === "TSLiteralType"
        ? literalText(type.indexType.literal)
        : undefined;
      if (type.type === "TSIndexedAccessType" && field === undefined) continue;
      const owner = generated.get(typeName(type.type === "TSIndexedAccessType" ? type.objectType : type) ?? "");
      if (owner && catalogDiscriminants(owner.path, owner.imported, field).includes(value)) starts.add(init.expression.start);
    }
  }
  return starts;
}

function checkIdLocations(path: string, source: string): string[] {
  const parsed = parseSync(path, source);
  if (parsed.errors.length) throw new Error(`${path}: ${parsed.errors.map((error) => error.message).join("\n")}`);
  const locations: string[] = [];
  const roleLiterals = catalogLiterals(path, parsed.program);
  function recordRole(expression: ESTree.Node) {
    if (expression.type === "Literal" || (expression.type === "TemplateLiteral" && expression.expressions.length === 0)) {
      roleLiterals.add(expression.start);
    }
  }
  function record(value: unknown, start: number, findingPrefix = false) {
    if (typeof value !== "string" || roleLiterals.has(start)) return;
    if (!checkIds.has(value) && !(findingPrefix && value.endsWith(":") && value.split(":").some((id) => checkIds.has(id)))) return;
    const lines = source.slice(0, start).split(/\r\n|[\r\n\u2028\u2029]/);
    locations.push(`app/src/${path}:${lines.length}:${lines.at(-1)!.length + 1} ${value}`);
  }
  new Visitor({
    BinaryExpression(node) {
      if (node.operator !== "===" && node.operator !== "!==") return;
      if (isFindingRole(node.left)) recordRole(node.right);
      if (isFindingRole(node.right)) recordRole(node.left);
    },
    SwitchStatement(node) {
      if (!isFindingRole(node.discriminant)) return;
      for (const arm of node.cases) if (arm.test) recordRole(arm.test);
    },
    CallExpression(node) {
      const { callee, arguments: args } = node;
      if (callee.type !== "MemberExpression" || propertyName(callee.property) !== "startsWith") return;
      const prefix = args[0];
      const value = literalText(prefix);
      if (prefix && value && !checkIds.has(value)) record(value, prefix.start, true);
    },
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

test("the ceiling counts check IDs even when they share the spelling of a typed role", () => {
  const path = "views/Example.tsx";
  const source = [
    'const role = finding.facts?.refine_role === "regression";',
    'const cause = "large-rows" === finding.facts?.cause;',
    'switch (finding.facts?.signal_slot) { case "slow-storage": render("regression"); break; }',
    'const check = finding.check === "regression";',
    'const similar = finding.metadata?.refine_role === "regression";',
    'const expression = finding.facts?.refine_role === ("regression" + suffix);',
  ].join("\n");
  expect(checkIdLocations(path, source).map((location) => Number(location.split(":")[1]))).toEqual([3, 4, 5, 6]);
});

test("only declarations checked against a closed value catalog exempt a shared spelling", () => {
  const source = [
    'import type { TileKey as Key } from "../gen/TileKey";',
    'import type { MysqlFact } from "../gen/MysqlFact";',
    'import type { CheckId } from "../gen/CheckId";',
    'interface Activity { deadlocks(): unknown }',
    'export const tile = "deadlocks" satisfies Key;',
    'const health = "cluster-health" satisfies MysqlFact["kind"];',
    'const command = "deadlocks" satisfies keyof Activity;',
    'const renamed = "deadlocks" satisfies CheckId;',
    'const tags = new Set(["cluster-health", "deadlocks"]);',
    'const copied = { check: raw.check };',
    'const direct = copied.check === ("deadlocks" satisfies Key);',
    'const mistaken = "regression" satisfies Key;',
    'const hidden = "deadlocks" as Key;',
    'const box = ["deadlocks"] satisfies Key[];',
    'const another = raw.check === "deadlocks";',
    'const included = tags.has(renamed) || tags.has(another);',
  ].join("\n");
  expect(checkIdLocations("views/Example.tsx", source).map((location) => Number(location.split(":")[1])))
    .toEqual([8, 9, 9, 11, 12, 13, 14, 15]);
});

test("compound finding IDs cannot hide a check-ID prefix decision", () => {
  const found = checkIdLocations("views/Example.ts", 'const picked = renamed.id.startsWith("sql-lint:unindexed-fk:");');
  expect(found).toEqual(["app/src/views/Example.ts:1:38 sql-lint:unindexed-fk:"]);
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
