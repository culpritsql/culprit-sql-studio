import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { parseSync, Visitor } from "vite";
import engines from "../gen/engines.json";

export const root = fileURLToPath(new URL("../../../", import.meta.url));
export const classes = ["a", "b", "c", "d", "e", "f", "g"] as const;
type SiteClass = (typeof classes)[number];
export type Counts = Partial<Record<SiteClass, number>>;

const engineIds = new Set(Object.keys(engines));
const productIds = new Set<string>(Object.values(engines).flatMap(({ products }) => products.map(({ id }) => id)));
const formats = new Set(
  Array.from(readFileSync(join(root, "app/src/gen/PlanFormat.ts"), "utf8").matchAll(/"([^"]+)"/g), (match) => match[1]),
);
const sharedReports = new Set([
  "CleanupReport", "ConnectionOutcomeReport", "CounterRatioReport", "GenericSection", "HistoricalSourceOverhead", "JobEntryRow", "JobsReport", "JobsSection",
  "MaintenanceProgressReport", "MemoryParticipantsReport", "ProviderAcquisitionReport", "ReplicationReport",
  "RetainedFailureReport", "StatementWorkReport", "WaitCounterReport",
]);
const nativeReports = new Set(["CdcReport", "ChangeFeedReport"]);
const operationalReports = readFileSync(join(root, "app/src/gen/OperationalReports.ts"), "utf8");
for (const [, report] of operationalReports.matchAll(/^import type { (\w+) }/gm)) {
  if (report && !sharedReports.has(report)) nativeReports.add(report);
}
const aliases = new Set(["sql server", "postgresql", "timescaledb", "yugabytedb", "azure sql", "mariasql", "tsql", "ysql", "docdb", "showplanxml", "sqlplan"]);
const nativeSources = new Set(["docdb-activity-history", "pg-stat-statements", "query-store", "performance-schema"]);
const languages = new Set(["StandardSQL", "MSSQL", "PostgreSQL", "MySQL", "MariaSQL", "SQLite"]);
const nativeType = /^(?:Mssql|Mysql|MySql|Postgres|Yugabyte|Sqlite|Clickhouse|ClickHouse|Timescale|MariaDb|MariaDB|Docdb)(?:[A-Z]|$)/;
const planField = /^(?:docdb|current_type_schema|operator_shape|page_server_io|compiled_parameters|Parameters|flavor|EstimateCPU|EstimateIO|Rows Removed by Filter|I\/O (?:Read|Write) Time|WAL Bytes)$/;
const planType = /^(?:DocdbMetrics|MssqlCurrentTableType|MssqlCurrentTypeSchema|MssqlIndexParentKind|PlanPageServerIo)$/;

// A syntax ratchet for direct names. It does not resolve aliases, computed keys or types.
export function isGenericSource(file: string): boolean {
  if (!/\.[cm]?tsx?$/.test(file)
    || /(?:^|\/)(?:gen|generated|dist|node_modules|tests?|__tests__|e2e|fixtures?|__fixtures__|demos?)(?:\/|$)|[._](?:test|spec|fixtures?)\.[cm]?tsx?$/.test(file)) return false;
  if (file === "app/src/views/engine-registry.tsx" || /^app\/src\/lib\/demo-(?:api|cloud)\.ts$/.test(file)) return false;
  const owner = /^app\/src\/(?:views|lib\/providers)\/([^/]+)\//.exec(file)?.[1];
  return !owner || !engineIds.has(owner);
}

function siteClass(file: string, value: string, quoted: boolean, before: string, after: string, importPath: boolean): SiteClass | undefined {
  const lower = value.toLowerCase();
  const line = before + value + after;
  const modulePath = importPath || (quoted && /\bimport\s*\(\s*$/.test(before));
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
  const files = Bun.spawnSync(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "*.ts", "*.tsx", "*.mts", "*.cts"], { cwd: root });
  if (files.exitCode !== 0) throw new Error(files.stderr.toString());
  const sources = [...new Set(files.stdout.toString().split("\0"))].filter(isGenericSource).sort();
  const counts: Record<string, Counts> = {};
  for (const file of sources) {
    const fullPath = join(root, file);
    if (!existsSync(fullPath)) continue;
    const found = countSites(file, readFileSync(fullPath, "utf8"));
    if (Object.keys(found).length) counts[file] = found;
  }
  return counts;
}
