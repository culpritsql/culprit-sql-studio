import { expect, test } from "bun:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { artifactRequest, matchesArtifactRequest, selectedOriginals, participantOriginals } from "./archive-artifacts";
import { ArchiveArtifacts } from "../views/archives/ArchiveArtifacts";
import { warehouseArtifactCase } from "../test/warehouse-artifacts";
import { warehouseIncidentCase } from "../test/warehouse-incidents";
const resource = { namespace_id: "a".repeat(64), database: "b".repeat(64) };
function selection() {
  const waiter = warehouseIncidentCase().report.incidents[0]!.case.participants.entries[0]!;
  const known = waiter.statements[0]!;
  if (known.kind !== "suffered") throw new Error("Expected the statement that waited");
  return { references: participantOriginals(waiter), sql: known.statement.sql };
}
test("artifact selection preserves original roles and makes complete recovery authorization explicit without a native route", () => {
  const query = artifactRequest(resource, selection()); expect(query.references).toEqual(selection().references);
  expect(query.full_payloads).toBe(true); expect(query.text).toEqual({ kind: "complete" });
  const payload = selection().sql;
  expect(query.expected_sql_sha256).toBe(payload.state === "available" ? payload.sha256 : null);
  expect(() => artifactRequest(resource, { references: [], sql: null })).toThrow();
});
test("a selection of more originals than one read opens is read in pages, each original once", () => {
  const [original] = selection().references;
  const originals = Array.from({ length: 33 }, (_, row_ordinal) => ({ ...original!, row_ordinal }));
  const selected = { references: [...originals, originals[0]!, originals[20]!], sql: null };
  expect(selectedOriginals(selected)).toEqual(originals);
  const page = (first: number) => artifactRequest(resource, selected, first).references.map((row) => row.row_ordinal);
  expect([page(0).length, page(0)[0], page(0)[15]]).toEqual([16, 0, 15]);
  expect([page(16).length, page(16)[0], page(16)[15]]).toEqual([16, 16, 31]);
  expect(page(32)).toEqual([32]);
  expect(() => page(33)).toThrow();
});
test("a cloned reordered IPC query matches but another namespace native ref or payload mode cannot replace the selection", () => {
  const request = artifactRequest(resource, selection()), report = warehouseArtifactCase(request);
  report.query = { expected_sql_sha256: request.expected_sql_sha256, text: request.text, references: structuredClone(request.references), full_payloads: request.full_payloads, resource: { database: resource.database, namespace_id: resource.namespace_id } };
  expect(matchesArtifactRequest(report, request)).toBe(true);
  report.query.resource.namespace_id = "c".repeat(64); expect(matchesArtifactRequest(report, request)).toBe(false);
  report.query = structuredClone(request); report.query.references[0]!.row_ordinal++; expect(matchesArtifactRequest(report, request)).toBe(false);
  report.query = structuredClone(request); report.query.text = { kind: "inventory", chunk_chars: 128 }; expect(matchesArtifactRequest(report, request)).toBe(false);
});
test("full original SQL remains complete escaped text with concise expandable evidence and no private locator display", () => {
  const report = warehouseArtifactCase(artifactRequest(resource, selection()));
  const body = report.records[0]!.artifacts[0]!.payload;
  if (body.kind !== "complete" || body.payload.state !== "available") throw new Error("Expected complete presentation payload");
  const html = renderToStaticMarkup(createElement(ArchiveArtifacts, { value: report }));
  expect(html).toContain("COMPLETE_RETAINED_BODY"); expect(html).toContain("&lt;script&gt;retained-data&lt;/script&gt;");
  expect(html).toContain(body.payload.text.slice(-80).replaceAll("<", "&lt;").replaceAll(">", "&gt;"));
  expect(html).not.toContain("<script>"); expect(html).not.toContain(report.records[0]!.reference.manifest_sha256);
  expect(html).toContain("<details>"); expect(html).not.toContain("/record/data/statement");
});

test("a participant offers every row that it rests on: what saw it, who named it, and what a proof cites", () => {
  const participant = warehouseIncidentCase().report.incidents[0]!.case.participants.entries[0]!;
  const row = (row_ordinal: number) => ({ ...participant.evidence[0]!, row_ordinal });
  const known = participant.statements[0]!;
  if (known.kind !== "suffered") throw new Error("Expected the statement that waited");
  const { statement } = known, at = "2026-11-22T10:00:00Z";
  const relations = [{ when: { kind: "look" as const, at }, request: null, transaction: null, held: null }];
  participant.sightings = [{ observed_at: at, waited: null, state: null, native_state: null, command: null, database: null, elapsed_ms: null, last_request_started_ms: null, last_request_ended_ms: null, logged_in_ms: null, reserved_memory_bytes: null, held: null, wait: null, waiters: null, transaction: null, evidence: row(1) }];
  participant.evidence = [row(2)];
  participant.statements = [
    { kind: "supported", statement, support: [{ why: { kind: "own-transaction" }, relations }, { why: { kind: "seen-on-object", observed_at: at, evidence: [row(3)] }, relations }] },
    { kind: "responsible", statement: { statement: { ...statement, history: { kind: "family", queries: [{ query_id: "7", qualifiers: {} }], omitted_queries: 0, evidence: [row(5)] } }, relations, proof: { kind: "queued-request" }, evidence: [row(4)] } },
    { kind: "disputed", statement: { statement, relations, proof: { kind: "running-task" }, evidence: [row(6)] }, against: [{ kind: "native", data: { id: "0xb", qualifiers: {} } }] },
    { kind: "current", statement: { ...statement, history: { kind: "no-match", captures: [] } } },
  ];
  expect(participantOriginals(participant).map((reference) => reference.row_ordinal)).toEqual([1, 2, 3, 4, 5, 6]);
});
