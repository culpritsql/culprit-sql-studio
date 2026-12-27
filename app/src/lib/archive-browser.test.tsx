import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import Archives from "../views/Archives";
import { ArchiveConnectionForm } from "../views/archives/ArchiveConnectionForm";
import { ArchiveIncident } from "../views/archives/ArchiveIncident";
import { archiveForms, previewArchiveKinds } from "./archive-connection";
import { archiveTimeInput, archiveUtcInput } from "./archive-time";
import { warehouseIncidentCase } from "../test/warehouse-incidents";
import { t } from "./i18n";
test("archive navigation/form are independent of a native database connection and never ask for configuration JSON", () => {
  const html = renderToStaticMarkup(<Archives />); expect(html).toContain(t("ui.archives.title")); expect(html).toContain(t("ui.archives.intro"));
  const form = renderToStaticMarkup(<ArchiveConnectionForm forms={archiveForms(previewArchiveKinds())!} client={async () => { throw new Error("not invoked during render"); }} onSaved={() => {}} onCancel={() => {}} />);
  expect(form).toContain(t("ui.archives.warehouse_profile")); expect(form).toContain(t("ui.archives.recovery_profile"));
  expect(form).toContain(t("ui.archives.pipeline")); expect(form).not.toContain("<textarea"); expect(form).not.toContain("NewConnection");
});
test("archive setup exposes only fields supported by this host", () => {
  const forms = archiveForms({ stores: ["clickhouse"], recoveries: ["s3"] })!;
  const html = renderToStaticMarkup(<ArchiveConnectionForm forms={forms}
    client={async () => { throw new Error("not invoked during render"); }} onSaved={() => {}} onCancel={() => {}} />);
  expect(html).toContain(t("ui.new_connection_form.password"));
  expect(html).toContain(t("ui.archives.expected_owner"));
  expect(html).not.toContain('value="adx"');
  expect(html).not.toContain('value="azure-blob"');
  expect(html).not.toContain('name="warehouseTenant"');
  expect(html).not.toContain('name="recoveryTenant"');
});
test("UTC around input rejects offset-free native labels, invalid dates and accidental local-time interpretation", () => {
  expect(archiveUtcInput("2026-11-22T10:23")).toBe("2026-11-22T10:23:00.000Z");
  for (const value of ["2026-02-30T10:23", "2026-11-22 10:23", "2026-11-22T10:23+02:00", "native-last-request"]) expect(archiveUtcInput(value)).toBeNull();
  expect(archiveTimeInput("2026-11-22T12:23:17+02:00")).toBe("2026-11-22T10:23");
});
test("an incident says how far the cause is known, who took part, and who waited for whom", () => {
  const value = warehouseIncidentCase();
  const incident = value.report.incidents[0]!;
  expect(incident.entry.original).toBeNull();
  expect(incident.revision_reference.stream).toBe("operational-samples");
  expect(incident.revision_reference.native_key).toEqual({ kind: "operational", data: { source: "culprit-diagnostics", key: incident.entry.revision_id } });
  const html = renderToStaticMarkup(<ArchiveIncident value={value} />);
  for (const key of ["view.case.status.candidates_only", "ui.archives.participants", "ui.archives.waits", "ui.archives.mechanism", "ui.archives.action", "ui.archives.verification", "ui.archives.caller_limit", "ui.archives.partial"]) expect(html).toContain(t(key));
  for (const words of ["view.case.statement.suffered", "view.case.statement.supported", "view.case.support.held_scarce_resource"]) expect(html).toContain(t(words));
  expect(html).not.toContain(t("view.case.statement.responsible"));
  expect(html).toContain("SELECT affected"); expect(html).toContain("SELECT candidate");
  expect(html).toContain(t("view.case.wait.named_for", { waiter: "Session presentation-waiter", elapsed: "4.2 s", blocker: "Session presentation-blocker" }));
  expect(html).toContain("Original schema context unavailable"); expect(html).toContain(value.report.incidents[0]!.entry.phase);
  expect(html).toContain("database-user"); expect(html).not.toContain("<img"); expect(html).not.toContain("<script>"); expect(html).toContain("&lt;script&gt;"); expect(html).toContain("&lt;img");
  expect(html).not.toContain("interrupt_session"); expect(html).not.toContain("Kill session");
  expect(html).not.toMatch(/<details[^>]*\bopen(?:=|\s|>)/);
  expect(html).toContain("Session presentation-blocker kept 1 request waiting.");
  expect(html).toContain(t("view.case.said", { kind: t("view.case.claim.observed"), text: "Original lock dependency" }));
  expect(html).toContain(t("view.case.said", { kind: t("view.case.claim.hypothesis"), text: "The lock could have grown to the whole table" }));
  expect(html).toContain(t("view.case.impact.longest", { longest: "4.2 s" }));
  const reason = { text: t("view.case.status.unestablished") };
  incident.case = { ...incident.case, headline: null, status: "unestablished", confidence: { level: "low", reasons: [reason] }, impact: { score: 0, waiting: null, shares: [], over_day: [] }, claims: [], participants: { ...incident.case.participants, entries: [], edges: [] } };
  const unknown = renderToStaticMarkup(<ArchiveIncident value={value} />); expect(unknown).toContain(t("view.case.status.unestablished").replaceAll("'", "&#x27;")); expect(unknown).toContain(t("ui.archives.mechanism_unknown"));
});
test("an incident says where its analysis comes from, and only its own", () => {
  const value = warehouseIncidentCase(); const incident = value.report.incidents[0]!;
  const interpretation = { analysis_id: incident.analysis_id, revision_id: incident.entry.revision_id, rules_version: "rules-2", by_current_rules: false, others: [], explanation: "Made by other rules <b>." };
  value.report.interpretations = [interpretation];
  expect(renderToStaticMarkup(<ArchiveIncident value={value} />)).toContain("Made by other rules &lt;b&gt;.");
  value.report.interpretations = [{ ...interpretation, revision_id: "another" }];
  expect(renderToStaticMarkup(<ArchiveIncident value={value} />)).not.toContain("Made by other rules");
});

test("what the machines had left stands beside an incident and never passes for its cause", () => {
  const value = warehouseIncidentCase(); const incident = value.report.incidents[0]!;
  expect(renderToStaticMarkup(<ArchiveIncident value={value} />)).not.toContain(t("ui.archives.machines"));
  const read = { from: "2026-11-22T09:59:00Z", until: "2026-11-22T09:59:01Z" };
  incident.case = { ...incident.case, claims: [], machines: { read, said: [{ text: "Node n1 had 1.0 GB <b>left</b>." }] } };
  const html = renderToStaticMarkup(<ArchiveIncident value={value} />);
  for (const shown of [t("ui.archives.machines"), "Node n1 had 1.0 GB &lt;b&gt;left&lt;/b&gt;.", t("ui.archives.mechanism_unknown")]) expect(html).toContain(shown);
});

test("a session without SQL still shows its client and what it waited for", () => {
  const value = warehouseIncidentCase();
  const incident = value.report.incidents[0]!;
  const waiter = incident.case.participants.entries[0]!;
  waiter.statements = [];
  waiter.client = { application: "nightly-import", user: "orders_job", host: "worker-7" };
  waiter.sightings = [{ observed_at: "2026-11-22T10:00:00Z", waited: true, state: "waiting", native_state: null, command: null, database: "shop <script>", elapsed_ms: null, last_request_started_ms: null, last_request_ended_ms: null, logged_in_ms: null, reserved_memory_bytes: null, held: null,
    wait: { wait_type: "PAGELATCH_EX", resources: [{ kind: "memory-page", native: { id: "2:1:128", qualifiers: {} } }], elapsed_ms: "4200" }, waiters: null, transaction: null, evidence: waiter.evidence[0]! }];
  incident.case.participants = { ...incident.case.participants, entries: [waiter], edges: [] };
  const html = renderToStaticMarkup(<ArchiveIncident value={value} onArtifacts={() => {}} />);
  for (const shown of ["Session presentation-waiter", "nightly-import", "orders_job", "worker-7", "shop &lt;script&gt;", "PAGELATCH_EX", "2:1:128", "4.2"]) expect(html).toContain(shown);
  expect(html).toContain(t("artifact.ui.open"));
});

test("a request without a current statement shows its procedure and says that the statement isn't known", () => {
  const value = warehouseIncidentCase();
  const known = value.report.incidents[0]!.case.participants.entries[0]!.statements[0]!;
  if (known.kind !== "suffered") throw new Error("Expected the statement that waited");
  known.statement.sql = { state: "unavailable", reason: "not-collected" };
  known.statement.code = { identity: { handle: "0x03", database_id: null }, phase: "ended", content: { kind: "module", object: { id: "42", qualifiers: {} }, name: "sales.close_day" } } as unknown as NonNullable<typeof known.statement.code>;
  known.statement.history = { kind: "exact", query: { query_id: "812<b>", qualifiers: {} }, plans: [{ identity: { plan_id: "31", query: { query_id: "812<b>", qualifiers: {} }, qualifiers: {} }, plan_hash: null, link: "running" }], evidence: [] };
  const html = renderToStaticMarkup(<ArchiveIncident value={value} />);
  expect(html).toContain("sales.close_day"); expect(html).toContain("query 812&lt;b&gt; of the query history"); expect(html).toContain("plan 31");
});

test("a statement that stands in a procedure shows its SQL and names the procedure", () => {
  const value = warehouseIncidentCase();
  const known = value.report.incidents[0]!.case.participants.entries[0]!.statements[0]!;
  if (known.kind !== "suffered") throw new Error("Expected the statement that waited");
  known.statement.sql = { state: "available", text: "UPDATE sales.days SET closed = ?" } as unknown as typeof known.statement.sql;
  known.statement.code = { identity: { handle: "0x03", database_id: null }, phase: "running", content: { kind: "module", object: { id: "42", qualifiers: {} }, name: "sales.close_day" } } as unknown as NonNullable<typeof known.statement.code>;
  const html = renderToStaticMarkup(<ArchiveIncident value={value} />);
  expect(html).toContain("UPDATE sales.days"); expect(html).toContain("sales.close_day");
  expect(html).not.toContain(t("view.request_code.unknown"));
});
