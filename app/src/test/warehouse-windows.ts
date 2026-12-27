// Presentation-only synthetic window records. No manifest/body proof is fabricated or sent to authentication.
// Rust EvidenceService controls own actual canonical archive/EOF tests; this fixture exercises only UI text/lifetimes.
import type { WarehouseWindowQuery } from "../gen/WarehouseWindowQuery";
import type { WarehouseWindowReport } from "../gen/WarehouseWindowReport";
import type { WarehouseWindowComparison } from "../gen/WarehouseWindowComparison";
import type { WarehouseWindowComparisonQuery } from "../gen/WarehouseWindowComparisonQuery";
import type { DefinitionPayload } from "../gen/DefinitionPayload";
import type { DerivedCase } from "../gen/DerivedCase";
import type { DiagnosticEvidenceRef } from "../gen/DiagnosticEvidenceRef";
import type { Finding } from "../gen/Finding";
import type { QueryChange } from "../gen/QueryChange";
import { partial } from "./fixtures";
import { warehouseIncidentCase } from "./warehouse-incidents";
/** The statement that a check found, with its part of the run time and its text, or the reason why that isn't there. */
export function foundByCheck(reference: DiagnosticEvidenceRef, sql: DefinitionPayload): DerivedCase {
  const [from, until] = ["2026-11-22T09:00:00Z", "2026-11-22T10:00:00Z"];
  const reason = "Statements that may be responsible are known. None of them is confirmed.";
  const when = { kind: "measured" as const, from, until };
  const hour = {
    measure: { kind: "elapsed" as const }, own: 400_000, own_extent: "exact" as const, of: "recorded-statements" as const, whole: 720_000, whole_extent: "exact" as const,
    from, until, periods: 1, expected_periods: 1, calls: 12_026, also_in_callers: true, earlier: null,
  };
  const day = { ...hour, own: 2_736_669, whole: 4_970_067, from: "2026-11-21T10:00:00Z", periods: 7, expected_periods: 24, calls: 84_184 };
  return {
    headline: null, status: "candidates-only", confidence: { level: "medium", reasons: [{ text: reason, source: { kind: "text", text: reason } }] },
    impact: { score: 40, waiting: null, shares: [hour], over_day: [day] },
    claims: [],
    participants: {
      entries: [{
        id: "measured", actor: null, roles: [{ when, roles: ["contributor"] }], sightings: [], unseen: null, narrowed: [], unproven: [],
        client: null, client_library: null, client_process_id: null, evidence: [reference],
        statements: [{ kind: "supported", support: [{ why: { kind: "found-by-check" }, relations: [{ when, request: null, transaction: null, held: null }] }], statement: {
          identity: { kind: "statement-counters", data: { query_id: "17", qualifiers: {} } },
          code: null, query_hash: null, history_name: null, object: null, sql, observed_at: null, history: null,
        } }],
      }],
      edges: [], shared_waits: [], parts: [], omitted_entries: 0, omitted_edges: 0, omitted_shared_waits: 0, small_holders: null, counted_ends: [], omits_looks: false, shortens_texts: false,
    },
  };
}

export function warehouseWindowCase(request: WarehouseWindowQuery, marker = "window finding"): WarehouseWindowReport {
  const incident = warehouseIncidentCase("Window victim", request.resource.database);
  incident.report.from = request.window.from; incident.report.until = request.window.until;
  const activity = incident.report.incidents[0]!.case.participants.entries[0]!.evidence[0]!;
  const original = { capture: activity.capture, manifest_sha256: activity.manifest_sha256!, source_scope_id: activity.source_scope_id };
  const gold = { capture: { observation_id: `presentation-gold:${request.after == null ? "first" : "second"}`, revision: { outbox_id: "presentation-only", owner_epoch: "1", sequence: "3" } }, manifest_sha256: "f".repeat(64), source_scope_id: "a".repeat(64) };
  const finding = partial<Finding>({ id: "presentation:window", check: "presentation", title: marker,
    summary: "Recorded <script>finding</script> text", severity: "medium", confidence: "medium",
    fix: { summary: "Historical action", sql: "SELECT '<script>fix</script>'", cost: null },
    verify: ["Verify against fresh original evidence"], caveats: [], metrics: [], queries: [], inactive: false });
  const placement = { time: { kind: "unknown" as const }, overlaps_window: null, read_complete: false,
    qualification: "Original native clock unavailable" };
  return { request, discovery_complete: request.after != null, originals: [], workload: { kind: "not-requested" },
    next: request.after == null ? { selection_key: "e".repeat(64), position: { resource_id: "a".repeat(64), source_id: "b".repeat(64), range_id: "c".repeat(64) } } : null,
    incidents: incident.report, incident_limitations: incident.analysis_limitations,
    answers: { cases: 3, worst: [{ kind: "finding", case_id: "presentation:window", analysis_id: "d".repeat(64), title: marker,
      headline: "One statement took <b>most</b> of the run time.", statements: { form: "first", data: { kind: "suffered", sql: "SELECT '<script>ranked</script>'" } },
      status: "candidates-only", confidence: "medium", score: 40, action: "Historical action", is_open: true,
      seen_from: request.window.from, seen_until: request.window.until, readings: 1 }] },
    published: [{ context: { capture: gold, description: { analysis_id: "d".repeat(64),
      analyzer: { component: "presentation-only", version: "1", revision: null }, rules_version: "presentation-only",
      language: "en", display: { connection_alias: "window archive", environment: null, database_name: null },
      recorded_at: request.as_of, observed_from: request.window.from, observed_until: request.window.until,
      judged_read_from: request.as_of, judged_read_until: request.as_of,
      inputs: [{ capture: original, role: "observation", catalog: null }], origin: "retained-input", input_read_complete: false,
      counts: { incidents: 0, findings: 1, changes: 1 }, output_coverage: { incidents: { state: "context-unavailable", reason: "no-diagnostic-revisions" }, findings: { state: "evaluated" }, changes: { state: "evaluated" } },
      finding_evaluations: { checks: [], assessments: [], assessment_count: 0, omitted_assessments: 0 }, change_evaluations: [], context_issues: [] } },
      limitations: ["Original schema context unavailable"], copies: [gold], native_clock: { kind: "unknown" }, native_window_qualified: false, conclusive_checks: ["presentation"],
      rules: { kind: "other-rules", expected: "current rules" }, read_complete: false,
      findings: [{ finding: { analysis_id: "d".repeat(64), database: request.resource.database,
        display: { connection_alias: "window archive", environment: null, database_name: null }, identity: { subject: "a".repeat(64), id: "b".repeat(64) }, finding,
        inputs: [], case: foundByCheck(activity, { state: "available", text: "SELECT '<script>measured</script>'", sha256: "c".repeat(64), redaction_version: 1 }), guidance: "historical-requires-fresh-verification" }, placement }],
      changes: [{ change: { analysis_id: "d".repeat(64), database: request.resource.database,
        display: { connection_alias: "window archive", environment: null, database_name: null }, inputs: [],
        change: { id: "presentation:change", kind: "setting", source: "scans", action: "changed", at: request.window.until,
          after: request.window.from, until: null, title: { text: "Recorded <img> change" }, detail: { text: "Historical setting difference" },
          table: null, object: null, minor: false, by: null, job_execution: null } }, placement }],
    }], gaps: [], qualifications: ["Published page is partial; unknown is not a healthy empty window"],
    archive_work: { selected_rows: 2, queries: 3, pages: 1, returned_rows: 2, response_bytes: 2n, expanded_bytes: 0n, proof_bytes: 3n, recovery_objects: 0, recovery_bytes: 0n } };
}

/** One query the server judged slower. The fixture holds no numbers a view could judge it by. */
export function windowComparisonCase(request: WarehouseWindowComparisonQuery, headline = "SLOWER_QUERY"): WarehouseWindowComparison {
  const query = partial<QueryChange>({ query_id: "7", text: "SELECT '<script>archived</script>'", headline, status: "regressed" });
  return { request, qualifications: [],
    populations: [{ engine: "postgres", population: { kind: "unpartitioned" }, queries: [query], gaps: [] }] };
}
