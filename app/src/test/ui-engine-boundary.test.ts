import { expect, test } from "bun:test";
import { reviewed } from "./ui-engine-reviewed";
import { countSites, inventory, violations } from "./ui-engine-boundary";

test("generic TypeScript stays within the reviewed engine-name counts", () => {
  const actual = inventory();
  const files = new Set([...Object.keys(actual), ...Object.keys(reviewed)]);
  const failures = [...files].flatMap((file) => violations(file, actual[file] ?? {}, reviewed[file] ?? {}));
  expect(failures.join("\n")).toBe("");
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

test("removing a site requires lowering its reviewed count", () => {
  const path = "packages/culprit-plan-viewer/src/Example.ts";
  const allowed = countSites(path, 'const rawFormat = "showplan-xml";');
  expect(violations(path, countSites(path, "const rawFormat = profile.format;"), allowed)).toEqual([
    expect.stringContaining("Lower the reviewed count to 0."),
  ]);
});

test("comments, fixtures, and the composition root do not add reviewed sites", () => {
  const code = 'const logo = { mssql: asset };';
  expect(countSites("app/src/components/Generic.tsx", `// ${code}\n/* ${code} */`)).toEqual({});
  expect(countSites("app/src/views/engine-registry.tsx", code)).toEqual({});
  expect(countSites("app/src/components/Generic.test.tsx", code)).toEqual({});
});

test("owner-specific report imports count even when their names contain no engine id", () => {
  const file = "app/src/components/Generic.tsx";
  expect(countSites(file, 'import type { CdcReport } from "../gen/CdcReport";')).toEqual({ d: 2 });
  expect(countSites(file, 'import type { ChangeFeedReport } from "../gen/ChangeFeedReport";')).toEqual({ d: 2 });
  expect(countSites(file, 'import type { MemoryParticipantsReport } from "../gen/MemoryParticipantsReport";')).toEqual({ d: 2 });
  expect(countSites(file, 'import type { RetainedFailureReport } from "../gen/RetainedFailureReport";')).toEqual({});
  expect(countSites(file, 'import type { JobsReport } from "../gen/JobsReport";')).toEqual({});
  expect(countSites(file, 'import type { GenericSection } from "../gen/GenericSection";')).toEqual({});
  expect(countSites(file, 'import type { JobsSection } from "../gen/JobsSection";')).toEqual({});
  expect(countSites(file, 'import type { JobEntryRow } from "../gen/JobEntryRow";')).toEqual({});
});

test("shared components cannot import or re-export view composition", () => {
  const component = "app/src/components/Generic.tsx";
  for (const source of [
    'import { engineViews } from "../views/engine-registry";',
    'export { Queries } from "../views/Queries";',
    'const load = () => import("../views/ReportHealth");',
  ]) {
    expect(countSites(component, source)).toEqual({ d: 1 });
    expect(countSites("app/src/views/Overview.tsx", source)).toEqual({});
  }
  expect(countSites(component, 'import type { Report } from "../gen/Report";')).toEqual({});
});
