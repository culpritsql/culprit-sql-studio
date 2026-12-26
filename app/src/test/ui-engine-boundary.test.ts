import { expect, test } from "bun:test";
import { indexNotes, indexUsage } from "../lib/index-usage";
import { reviewed } from "./ui-engine-reviewed";
import { countSites, inventory, violations } from "./ui-engine-boundary";

test("generic TypeScript stays within the reviewed engine-name counts", () => {
  const actual = inventory();
  const files = new Set([...Object.keys(actual), ...Object.keys(reviewed)]);
  const failures = [...files].flatMap((file) => violations(file, actual[file] ?? {}, reviewed[file] ?? {}));
  expect(failures.join("\n")).toBe("");
});

test("the schema panel joins recorded index evidence without access to plans or display keys", () => {
  // Keep the input minimal so widening it to require a workload or plan breaks the type check.
  const query = { id: "q", text: "select 1" };
  Object.defineProperty(query, "plan", { get() { throw new Error("plan display fields cannot supply index evidence"); } });
  const recorded = { schema: "a.b", table: "c", index: "ix" };
  const entry = { ...recorded, query_id: query.id, ops: ["Seek"] };
  const note = { ...recorded, tone: "low" as const, text: "note", finding: null };
  const selected = { schema: "a.b", table: "c", name: "ix" };
  const other = { schema: "a", table: "b.c", name: "ix" };
  const uses = indexUsage([entry], [query]);
  const notes = indexNotes([note]);
  expect(uses(selected).map((use) => use.ops)).toEqual([["Seek"]]);
  expect(notes(selected)).toEqual([note]);
  expect(uses(other)).toEqual([]);
  expect(notes(other)).toEqual([]);
  for (const absent of [undefined, []]) {
    expect(indexUsage(absent, [query])(selected)).toEqual([]);
  }
});

test("the detail payload determines ownership, including arrays and shared report families", () => {
  const file = "app/src/lib/Generic.ts";
  for (const name of ["CompilationReport", "IndexedViewsReport"]) {
    expect(countSites(file, `type Detail = { report: ${name}<CollectionTarget> };`)).toEqual({ d: 1 });
  }
  expect(countSites(file, "type Shared = { report: RetainedFailureReport; evidence: DiagnosticEvidenceRef };")).toEqual({});
});

const examples = [
  ["a", 'if (sqlSyntax(engine) === "mssql") useBrackets();'],
  ["b", 'const logos = { mssql: icon };'],
  ["c", 'const supports = engine === "mssql";'],
  ["d", 'import type { MssqlObservation } from "../gen/Observation";'],
  ["e", "const schema = plan.native.facts.current_type_schema;"],
  ["f", 'import { MSSQL } from "@codemirror/lang-sql";'],
  ["g", 'const rawFormat = "showplan-xml";'],
] as const;

for (const [kind, code] of examples) {
  test(`a new class ${kind} site fails in a generic file and passes in an owner module`, () => {
    const generic = "app/src/components/Generic.tsx";
    const owner = "app/src/views/mssql/Owner.tsx";
    expect(countSites(generic, code)).toEqual({ [kind]: 1 });
    expect(violations(generic, countSites(generic, code), {})).toEqual([
      expect.stringContaining(`[${kind}]: 1 sites, 0 reviewed`),
    ]);
    expect(violations(owner, countSites(owner, code), {})).toEqual([]);
  });
}

test("native storage fields, table kinds and types stay with their engine panel", () => {
  const shared = "app/src/views/schema-table/Header.tsx";
  for (const [engine, site] of [
    ["postgres", 'const count = table.native?.engine === "postgres" ? table.native.facts.chunks : 0;'],
    ["yugabyte", 'const native = table.native?.engine === "yugabyte" ? table.native.facts : null;'],
    ["postgres", 'const selected = table.kind === "hypertable";'],
    ["postgres", 'import type { HypertableStorage } from "../../gen/HypertableStorage";'],
  ] as const) {
    expect(violations(shared, countSites(shared, site), {}), site).not.toEqual([]);
    expect(countSites("app/src/views/" + engine + "/Owner.tsx", site), site).toEqual({});
  }
  expect(countSites(shared, "const bytes = table.storage?.bloat_bytes;")).toEqual({});
});

test("removing a site requires lowering its reviewed count", () => {
  const path = "packages/culprit-plan-viewer/src/Example.ts";
  const allowed = countSites(path, 'const rawFormat = "showplan-xml";');
  expect(violations(path, countSites(path, "const rawFormat = profile.format;"), allowed)).toEqual([
    expect.stringContaining("Lower the reviewed count to 0."),
  ]);
});

test("comments and fixtures do not add reviewed sites", () => {
  const code = 'const logo = { mssql: asset };';
  expect(countSites("app/src/components/Generic.tsx", `// ${code}\n/* ${code} */`)).toEqual({});
  expect(countSites("app/src/components/Generic.test.tsx", code)).toEqual({});
});

test("the registry can only re-export panels for the declared owner", () => {
  const registry = "app/src/views/engine-registry.ts";
  const registration = 'export { panels as mssql } from "./mssql/index";';
  expect(countSites(registry, registration)).toEqual({});
  for (const change of [
    'export { health as mssql } from "./mssql/index";',
    'export { panels as postgres } from "./mssql/index";',
    'export { panels as mssql } from "./mssql/health";',
    'export * from "./mssql/index";',
    'export { panels as mssql, health } from "./mssql/index";',
    registration + '\nconst logo = { mssql: asset };',
  ]) expect(countSites(registry, change), change).not.toEqual({});
  for (const file of [registry, "app/src/views/engine-registry.tsx", "app/src/views/engine-panels.tsx"]) {
    expect(countSites(file, 'const logo = { mssql: asset };')).toEqual({ b: 1 });
  }
});

test("owner-specific report imports count even when their names contain no engine id", () => {
  const file = "app/src/components/Generic.tsx";
  expect(countSites(file, 'import type { CdcReport } from "../gen/CdcReport";')).toEqual({ d: 2 });
  expect(countSites(file, 'import type { CounterRatioReport } from "../gen/CounterRatioReport";')).toEqual({ d: 2 });
  expect(countSites(file, 'import type { ChangeFeedReport } from "../gen/ChangeFeedReport";')).toEqual({ d: 2 });
  expect(countSites(file, 'import type { CompilerAdmissionReport } from "../gen/CompilerAdmissionReport";')).toEqual({ d: 2 });
  // SQL Server's requests and MySQL's sessions share this form.
  expect(countSites(file, 'import type { MemoryParticipantsReport } from "../gen/MemoryParticipantsReport";')).toEqual({});
  expect(countSites(file, 'import type { RetainedFailureReport } from "../gen/RetainedFailureReport";')).toEqual({});
  expect(countSites(file, 'import type { JobsReport } from "../gen/JobsReport";')).toEqual({});
  expect(countSites(file, 'import type { GenericSection } from "../gen/GenericSection";')).toEqual({});
  expect(countSites(file, 'import type { JobsSection } from "../gen/JobsSection";')).toEqual({});
  expect(countSites(file, 'import type { JobEntryRow } from "../gen/JobEntryRow";')).toEqual({});
});

test("shared components cannot import or re-export view composition", () => {
  const component = "app/src/components/Generic.tsx";
  for (const source of [
    'import { enginePanels } from "../views/engine-panels";',
    'export { Queries } from "../views/Queries";',
    'const load = () => import("../views/ReportHealth");',
  ]) {
    expect(countSites(component, source)).toEqual({ d: 1 });
    expect(countSites("app/src/views/Overview.tsx", source)).toEqual({});
  }
  expect(countSites(component, 'import type { Report } from "../gen/Report";')).toEqual({});
});

test("only registered browser owners can keep native panels or adapter editors", () => {
  const code = 'const selected = plan.native.engine === "mssql";';
  const viewer = "packages/culprit-plan-viewer/src/engines";
  const wasm = "packages/culprit-wasm/src/engines";
  for (const folder of [viewer, wasm]) {
    expect(countSites(`${folder}/mssql/details.tsx`, code)).toEqual({});
    expect(countSites(`${folder}/invented/details.tsx`, code)).toEqual({ d: 1 });
    expect(countSites(`${folder}/index.ts`, 'export type { MssqlPlanFacts } from "./mssql/types.js";')).toEqual({});
    expect(countSites(`${folder}/index.ts`, 'export type { MssqlPlanFacts } from "./invented/types.js";')).not.toEqual({});
    expect(countSites(`${folder}/index.ts`, 'export { panel } from "./mssql/panel.js";' + code)).not.toEqual({});
    expect(countSites(`${folder}/index.ts`, 'export { panel } from "./mssql/../mysql/panel.js";')).not.toEqual({});
  }
  const editor = 'const type = "clickhouse";';
  expect(countSites("app/src/lib/archive-adapters/clickhouse/editor.ts", editor)).toEqual({});
  expect(countSites("app/src/lib/archive-adapters/mysql/editor.ts", editor)).toEqual({ g: 1 });
  expect(countSites("app/src/lib/archive-adapters/index.ts", editor)).toEqual({ g: 1 });
});
