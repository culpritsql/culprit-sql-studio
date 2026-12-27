import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import type { FindingFacts } from "../gen/FindingFacts";
import type { ListedMember } from "../gen/ListedMember";
import type { WarehouseWindowQuery } from "../gen/WarehouseWindowQuery";
import { ArchiveWindow } from "../views/archives/ArchiveWindow";
import { partial } from "../test/fixtures";
import { foundByCheck, warehouseWindowCase } from "../test/warehouse-windows";
import { matchesWindowRequest, nextWindowPage } from "./archive-window";
import { t } from "./i18n";
const request: WarehouseWindowQuery = { resource: { namespace_id: "a".repeat(64), database: "b".repeat(64) },
  window: { from: "2026-11-22T09:00:00Z", until: "2026-11-22T11:00:00Z" }, as_of: "2026-11-22T12:00:00Z",
  view: "published-answers", page_rows: 1, after: null };
test("copied continuation fixes resource namespace native window policy and cutoff without manufacturing authority", () => {
  const first = warehouseWindowCase(structuredClone(request));
  expect(matchesWindowRequest(structuredClone(first), request)).toBe(true);
  const next = nextWindowPage(first)!;
  expect(next).toEqual({ ...request, after: first.next });
  expect(next.resource).toEqual(request.resource); expect(next.window).toEqual(request.window);
  const last = warehouseWindowCase(next); expect(nextWindowPage(last)).toBeNull();
  expect(matchesWindowRequest(last, next)).toBe(true);
});
test("early warnings have pages like the other stored analyses", () => {
  const warnings = warehouseWindowCase({ ...structuredClone(request), view: "early-warnings" });
  expect(nextWindowPage(warnings)?.view).toBe("early-warnings");
  expect(matchesWindowRequest(warnings, { ...request, view: "early-warnings" })).toBe(true);
  expect(matchesWindowRequest(warnings, request)).toBe(false);
});
test("foreign namespaces changed windows cutoffs policies and incident resource responses cannot replace a selected page", () => {
  for (const mutate of [
    (value: ReturnType<typeof warehouseWindowCase>) => { value.request.resource.namespace_id = "f".repeat(64); },
    (value: ReturnType<typeof warehouseWindowCase>) => { value.request.window.from = "2026-11-22T08:00:00Z"; },
    (value: ReturnType<typeof warehouseWindowCase>) => { value.request.as_of = "2026-11-23T12:00:00Z"; },
    (value: ReturnType<typeof warehouseWindowCase>) => { value.request.view = "compatible-workload"; },
    (value: ReturnType<typeof warehouseWindowCase>) => { value.incidents.database = "c".repeat(64); },
  ]) { const result = warehouseWindowCase(structuredClone(request)); mutate(result); expect(matchesWindowRequest(result, request)).toBe(false); }
});
test("those who waited for each other stand together in the list, and the one that the server ended says so", () => {
  const value = warehouseWindowCase(structuredClone(request));
  const member = (id: string, sql: string | null, was_ended: boolean): ListedMember => ({
    actor: { kind: "wait-owner", data: { kind: "session", id, generation: null } }, sql, is_only_a_batch: false, was_ended });
  value.answers.worst[0]!.statements = { form: "ring", data: { more: 1,
    first: [member("82", "UPDATE b SET n = ?", true), member("81", "UPDATE a SET n = ?", false)] } };
  const html = renderToStaticMarkup(<ArchiveWindow value={value} />);
  expect(html).toContain("<p>Session 82 waited with this statement. The server ended it so that the others could go on.</p><pre>UPDATE b SET n = ?</pre>"
    + "<p>Session 81 waited with this statement.</p><pre>UPDATE a SET n = ?</pre><p>And 1 more waited in the same circle.</p>");
  // Another incident on the page names a statement that may be responsible. The list has only the deadlock.
  const list = html.slice(html.indexOf("<ol>"), html.indexOf("</ol>"));
  expect(list).toContain("Session 82"); expect(list).not.toContain(t("view.case.statement.supported"));
  value.answers.worst[0]!.statements = { form: "ring", data: { more: 0, first: [{ ...member("83", "SET NOCOUNT ON; UPDATE c SET n = ?", false), is_only_a_batch: true }, member("84", null, false)] } };
  const batch = renderToStaticMarkup(<ArchiveWindow value={value} />);
  expect(batch).toContain("Session 83 waited in this batch. Which of its statements waited isn&#x27;t known.</p><pre>SET NOCOUNT ON; UPDATE c SET n = ?</pre>");
  expect(batch).toContain("<p>Session 84 waited too. The text of its statement isn&#x27;t known.</p>");
});
test("a published page renders findings changes retained resolved incidents and unknown lineage as read-only text", () => {
  const value = warehouseWindowCase(structuredClone(request));
  const html = renderToStaticMarkup(<ArchiveWindow value={value} />);
  for (const key of ["ui.window.page_scope", "window.reader.historical_guidance", "window.reader.workload_not_requested", "window.reader.more"]) expect(html).toContain(t(key));
  expect(html).toContain("Original schema context unavailable"); expect(html).toContain("Original native clock unavailable");
  expect(html).toContain("&lt;script&gt;finding&lt;/script&gt;");expect(html).toContain("&lt;img&gt;");
  expect(html).not.toContain("<script>"); expect(html).not.toContain("<img>");
  expect(html).not.toContain("run_query"); expect(html).not.toContain("interrupt_session"); expect(html).not.toContain("Apply fix");
  expect(html).toContain(value.incidents.incidents[0]!.entry.phase);
  // Who is responsible stands in a finding as it does in an incident, and a share stands with both amounts.
  for (const key of ["view.case.status.candidates_only", "view.case.who.measured", "view.case.support.found_by_check", "view.case.impact.in_callers"]) expect(html).toContain(t(key).replaceAll("'", "&#x27;"));
  // The worst cases stand first, and it is said how many there are.
  expect(html).toContain(t("window.cli.answers", { n: 3, count: "3", shown: "1" }));
  expect(html).toContain("One statement took &lt;b&gt;most&lt;/b&gt; of the run time.");
  // The statement of the list waited here, so it's not taken for the responsible one.
  expect(html).toContain(`<p>${t("view.case.statement.suffered")}</p><pre>SELECT &#x27;&lt;script&gt;ranked`);
  expect(html.indexOf("&lt;script&gt;ranked&lt;/script&gt;")).toBeLessThan(html.indexOf(value.incidents.incidents[0]!.entry.phase));
  expect(html).toContain("measured"); expect(html).toContain("56% of all recorded run time");
  // The part of the whole day stands behind that of the hour, and it says how much of the day was read.
  expect(html).toContain("55% of all recorded run time (46 min of 1 h 23 min)");
  expect(html).toContain(t("view.case.impact.periods", { read: "7", all: "24" }));
  const inOriginal = t("evidence.cli.page_holders.sql_in_original");
  expect(html).not.toContain(inOriginal);
  const { finding } = value.published[0]!.findings[0]!;
  finding.case = foundByCheck(value.incidents.incidents[0]!.revision_reference, { state: "unavailable", reason: "kept-in-original" });
  expect(renderToStaticMarkup(<ArchiveWindow value={value} />)).toContain(inOriginal);
  finding.case = foundByCheck(value.incidents.incidents[0]!.revision_reference, { state: "unavailable", reason: "not-in-time" });
  expect(renderToStaticMarkup(<ArchiveWindow value={value} />)).toContain(t("evidence.cli.page_holders.sql_not_in_time").replace("'", "&#x27;"));
  // What came back is told once, and each time is the incident that tells it. The page has one of the two.
  const incident = value.incidents.incidents[0]!.entry;
  expect(html).not.toContain(t("ui.window.one_by_one", { n: 2, count: "2", shown: "1" }));
  finding.finding.facts = partial<FindingFacts>({ ...finding.finding.facts, incidents: [incident.episode_id, "9".repeat(64)] });
  const linked = renderToStaticMarkup(<ArchiveWindow value={value} />);
  expect(linked).toContain(t("ui.window.one_by_one", { n: 2, count: "2", shown: "1" }));
  expect(linked).toMatch(/<li><time [^>]*>[^<]+<\/time> [^<]+<\/li>/);
  // What was over at once happened when the server says so, and not when Culprit read of it.
  const run = { at: { clock: "of-server" as const, time: "2026-10-01T03:12:00" }, mark: "7" };
  incident.moments = { times: 1, first: run, last: run };
  const happened = t("incident.moment.listed", { clock: "server", times: 1, at: "2026-10-01T03:12:00" }).replaceAll("'", "&#x27;");
  expect(happened).toContain("2026-10-01T03:12:00");
  const dated = renderToStaticMarkup(<ArchiveWindow value={value} />);
  expect(dated).toContain(`<li><span>${happened}</span> `);
  expect(dated).not.toMatch(/<li><time /);
  const [worst] = value.answers.worst;
  const inList = `<strong>${worst!.title}</strong><p><span>${happened}</span></p>`;
  expect(dated.includes(inList)).toBe(false);
  worst!.moments = incident.moments;
  expect(renderToStaticMarkup(<ArchiveWindow value={value} />).includes(inList)).toBe(true);
  const missing = t("window.reader.unlinked_inputs", { n: 44, count: "44" });
  expect(html).not.toContain(missing);
  finding.unlinked_inputs = 44;
  expect(renderToStaticMarkup(<ArchiveWindow value={value} />)).toContain(missing);
});
