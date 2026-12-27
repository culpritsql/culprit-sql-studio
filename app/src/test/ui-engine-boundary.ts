import { readFileSync } from "node:fs";
import { join } from "node:path";
import { root, sourcePaths } from "./ui-sources";
import { parseSync, Visitor } from "vite";
import engines from "../gen/engines.json";

export const classes = ["a", "b", "c", "d", "e", "f", "g"] as const;
type SiteClass = (typeof classes)[number];
export type Counts = Partial<Record<SiteClass, number>>;

const engineIds = new Set(Object.keys(engines));
const productIds = new Set<string>(Object.values(engines).flatMap(({ products }) => products.map(({ id }) => id)));
const formats = new Set(
  Array.from(readFileSync(join(root, "app/src/gen/PlanFormat.ts"), "utf8").matchAll(/"([^"]+)"/g), (match) => match[1]),
);
function generatedContract(file: string) {
  const path = join(root, `app/src/gen/${file}.ts`);
  const parsed = parseSync(path, readFileSync(path, "utf8"));
  if (parsed.errors.length) throw new Error(parsed.errors[0]?.message);
  return parsed.program;
}

// A report can reuse a portable section even when no other engine wraps that section yet.
function portableSections() {
  const sections = new Set<string>();
  new Visitor({
    TSIntersectionType({ types }) {
      for (const type of types) {
        if (type.type === "TSTypeReference" && type.typeName.type === "Identifier") sections.add(type.typeName.name);
      }
    },
  }).visit(generatedContract("ReportSection"));
  return sections;
}

// Only the detail payload belongs to its engine. Its generic parameters can be
// shared contracts, such as a collection target or a diagnostic reference.
function detailPayloads(file: string) {
  const names = new Set<string>();
  new Visitor({
    TSPropertySignature({ key, typeAnnotation }) {
      if ((key.type === "Literal" ? key.value : key.type === "Identifier" ? key.name : undefined) !== "body") return;
      const body = typeAnnotation?.typeAnnotation;
      const payload = body?.type === "TSTypeReference" && body.typeName.type === "Identifier" && body.typeName.name === "Array"
        ? body.typeArguments?.params[0]
        : body;
      if (payload?.type !== "TSTypeReference" || payload.typeName.type !== "Identifier") {
        throw new Error(`Unexpected detail payload in ${file}`);
      }
      names.add(payload.typeName.name);
    },
  }).visit(generatedContract(file));
  if (!names.size) throw new Error(`No payloads in ${file}`);
  return names;
}
// Each engine's own reports stand in a file of their own, which the generated union names.
const ownReports = [...readFileSync(join(root, "app/src/gen/EngineReport.ts"), "utf8").matchAll(/"report": (\w+)/g)].map((match) => match[1]!);
if (!ownReports.length) throw new Error("No engine has a report of its own");
// A form that the reports of two engines have in common belongs to neither of them.
const payloads = ["NativeDetail", ...ownReports].flatMap((file) => [...detailPayloads(file)]);
const nativeReports = new Set(payloads.filter((name) => payloads.indexOf(name) === payloads.lastIndexOf(name)));
for (const name of [...detailPayloads("SharedDetail"), ...portableSections()]) nativeReports.delete(name);
const aliases = new Set(["sql server", "postgresql", "timescaledb", "hypertable", "yugabytedb", "azure sql", "mariasql", "tsql", "ysql", "docdb", "showplanxml", "sqlplan"]);
const nativeSources = new Set(["docdb-activity-history", "query-store", "performance-schema"]);
const languages = new Set(["StandardSQL", "MSSQL", "PostgreSQL", "MySQL", "MariaSQL", "SQLite"]);
const nativeType = /^(?:Mssql|Mysql|MySql|Postgres|Yugabyte|Sqlite|Clickhouse|ClickHouse|Timescale|Hypertable|MariaDb|MariaDB|Docdb)(?:[A-Z]|$)/;
const planField = /^(?:docdb|current_type_schema|operator_shape|page_server_io|compiled_parameters|Parameters|flavor|EstimateCPU|EstimateIO|Rows Removed by Filter|I\/O (?:Read|Write) Time|WAL Bytes)$/;
const planType = /^(?:DocdbMetrics|MssqlCurrentTableType|MssqlCurrentTypeSchema|MssqlIndexParentKind|PlanPageServerIo)$/;

// An owner comes from the same generated contract as the value it renders.
function archiveKinds(model: "WarehouseEndpoint" | "WarehouseRecovery") {
  const declaration = readFileSync(join(root, `app/src/gen/${model}.ts`), "utf8");
  const kinds = [...declaration.matchAll(/"kind": "([^"]+)"/g)].map((match) => match[1]!);
  if (!kinds.length) throw new Error(`No archive kinds in ${model}`);
  return kinds;
}
const adapters = new Set([...archiveKinds("WarehouseEndpoint"), ...archiveKinds("WarehouseRecovery")]);
const ownerRoots = new Map([
  ["app/src/views", engineIds],
  ["app/src/lib/providers", engineIds],
  ["app/src/lib/archive-adapters", adapters],
  ["packages/culprit-plan-viewer/src/engines", engineIds],
  ["packages/culprit-wasm/src/engines", engineIds],
]);

function belongsToOwner(file: string) {
  for (const [directory, owners] of ownerRoots) {
    if (!file.startsWith(directory + "/")) continue;
    const [name, child] = file.slice(directory.length + 1).split("/");
    return !!name && !!child && owners.has(name);
  }
  return false;
}

// A barrel may only re-export a declared owner's module. A lookup or local
// implementation belongs to generic code and goes through the normal check.
function ownerBarrel(file: string, program: ReturnType<typeof parseSync>["program"]): boolean {
  const directory = file.slice(0, file.lastIndexOf("/"));
  const owners = ownerRoots.get(directory);
  return !!owners && program.body.every((statement) => {
    if (statement.type !== "ExportNamedDeclaration" && statement.type !== "ExportAllDeclaration") return false;
    const path = statement.source?.value.match(/^\.\/([a-z0-9-]+)\/[a-zA-Z0-9-]+(?:\.js)?$/);
    const owner = path?.[1];
    if (!owner || !owners.has(owner)) return false;
    if (file !== "app/src/views/engine-registry.ts") return true;
    // The panel registry exposes just one named component set under its actual engine id.
    if (statement.type !== "ExportNamedDeclaration" || statement.source?.value !== `./${owner}/index`) return false;
    const [panels] = statement.specifiers;
    return statement.specifiers.length === 1 && panels?.type === "ExportSpecifier"
      && panels.local.type === "Identifier" && panels.local.name === "panels"
      && panels.exported.type === "Identifier" && panels.exported.name === owner;
  });
}

// A syntax ratchet for direct names. It does not resolve aliases, computed keys or types.
export function isGenericSource(file: string): boolean {
  if (!/\.[cm]?tsx?$/.test(file)
    || /(?:^|\/)(?:gen|generated|dist|node_modules|tests?|__tests__|e2e|fixtures?|__fixtures__|demos?)(?:\/|$)|[._](?:test|spec|fixtures?)\.[cm]?tsx?$/.test(file)) return false;
  if (/^app\/src\/lib\/demo-(?:api|cloud)\.ts$/.test(file)) return false;
  return !belongsToOwner(file);
}

function siteClass(file: string, value: string, quoted: boolean, before: string, after: string, importPath: boolean): SiteClass | undefined {
  const lower = value.toLowerCase();
  const line = before + value + after;
  const modulePath = importPath || (quoted && /\bimport\s*\(\s*$/.test(before));
  if (modulePath && file.startsWith("app/src/components/") && value.split("/").includes("views")) return "d";
  const property = /(?:\.|\[)\s*$/.test(before) || /^\s*:/.test(after);
  const planContext = /\b(?:plan|node|runtime|operator|facts|view)\b/i.test(before);
  if (property && (value === "sql_syntax" || value === "at_prefixed_compiled_parameters")) return "a";
  if ((planField.test(value) && property && planContext) || planType.test(value)) return "e";
  if (modulePath && planType.test(value.split("/").at(-1)?.replace(/\.js$/, "") ?? "")) return "e";
  if (languages.has(value) && (/codemirror/.test(line) || file.endsWith("/codemirror.ts"))) return "f";

  const format = formats.has(value) && (value !== "culprit" || /format/i.test(line));
  const exact = engineIds.has(lower) || productIds.has(lower) || aliases.has(lower) || format;
  const parts = lower.split(/[^a-z0-9]+/);
  const namedPath = quoted && parts.some((part) => engineIds.has(part) || productIds.has(part) || part === "docdb" || part === "sqlplan");
  const typeName = value.split("/").at(-1)?.replace(/\.js$/, "") ?? "";
  const ownedType = (modulePath || /(?:\bimport\b|\bexport\s+type\b|[<:|{])/.test(before))
    && (nativeType.test(typeName) || nativeReports.has(typeName));
  if (nativeSources.has(lower) && (quoted || property)) {
    return /(?:WaitsPanel|WorkloadUnlock)/.test(file) || /\b(?:supports|capability|available)\b/.test(line) ? "c" : "g";
  }
  if (!ownedType && !(exact && (quoted || property)) && !namedPath) return undefined;

  if (modulePath && /\.svg$/.test(value)) return "b";
  if (ownedType || modulePath) return "d";
  if (/\/codemirror\.ts$|\/completion\.ts$/.test(file) || /\bisMariadb\b/.test(line)) return "f";
  if (/\/(?:editor-sql|schema-model|lint-fixes)\.ts$/.test(file) || /\b(?:sqlSyntax|SqlSyntax|grammar|syntax)\b/i.test(line)) return "a";
  if (/\b(?:can|capability|ability|abilities|supports|available|source_problem|unsupported)\b/.test(line)) return "c";
  if (/\b(?:logo|logos|label|badge|aria-label)\b/i.test(line) || value.startsWith("ui.") || /^provider\.[^.]+\.source\./.test(value)) return "b";
  if (/\b(?:panel|panels|native|fact|section)\b/i.test(line) && !format) return "d";
  return "g";
}

export function countSites(file: string, source: string): Counts {
  const counts: Counts = {};
  if (!isGenericSource(file)) return counts;
  const parsed = parseSync(file, source);
  if (parsed.errors.length) throw new Error(`${file}: ${parsed.errors.map((error) => error.message).join("\n")}`);
  if (ownerBarrel(file, parsed.program)) return counts;
  const seen = new Set<number>();
  function record(value: unknown, start: number, end: number, quoted: boolean, importPath = false) {
    if (typeof value !== "string" || seen.has(start)) return;
    seen.add(start);
    const before = source.slice(source.lastIndexOf("\n", start - 1) + 1, start);
    const lineEnd = source.indexOf("\n", end);
    const after = source.slice(end, lineEnd < 0 ? undefined : lineEnd);
    const kind = siteClass(file, value, quoted, before, after, importPath);
    if (kind) counts[kind] = (counts[kind] ?? 0) + 1;
  }
  new Visitor({
    ImportDeclaration({ source }) { record(source.value, source.start, source.end, true, true); },
    ExportNamedDeclaration({ source }) {
      if (source) record(source.value, source.start, source.end, true, true);
    },
    ExportAllDeclaration({ source }) { record(source.value, source.start, source.end, true, true); },
    Literal(node) { record("regex" in node ? node.regex.pattern : node.value, node.start, node.end, true); },
    TemplateLiteral(node) {
      if (!node.expressions.length) record(node.quasis[0]?.value.cooked, node.start, node.end, true);
    },
    Identifier(node) { record(node.name, node.start, node.end, false); },
  }).visit(parsed.program);
  return counts;
}

export function violations(file: string, actual: Counts, allowed: Counts): string[] {
  return classes.flatMap((kind) => {
    const seen = actual[kind] ?? 0;
    const reviewed = allowed[kind] ?? 0;
    if (seen === reviewed) return [];
    return seen > reviewed
      ? [`${file} [${kind}]: ${seen} sites, ${reviewed} reviewed. Move new engine names to an owner module or use portable facts.`]
      : [`${file} [${kind}]: ${seen} sites, ${reviewed} reviewed. Lower the reviewed count to ${seen}.`];
  });
}

/** Read tracked working-tree files and new files before they are added. */
export function inventory(): Record<string, Counts> {
  const sources = sourcePaths().filter(isGenericSource);
  const counts: Record<string, Counts> = {};
  for (const file of sources) {
    const fullPath = join(root, file);
    const found = countSites(file, readFileSync(fullPath, "utf8"));
    if (Object.keys(found).length) counts[file] = found;
  }
  return counts;
}
