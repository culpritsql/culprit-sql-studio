// Presentation-only synthetic derived record over Rust's unverified local history artifact.
// These typed references have no manifest/body proof and are NEVER supplied to backend authentication.
import { incidentHistoryCase } from "./incident-history";
import type { WarehouseIncidentView } from "../gen/WarehouseIncidentView";
import type { DiagnosticEvidenceRef } from "../gen/DiagnosticEvidenceRef";

type Case = WarehouseIncidentView["report"]["incidents"][number]["case"];
type Participants = Case["participants"];
type Participant = Participants["entries"][number];

const displayOnly = (text: string) => ({ kind: "text" as const, text });

export function warehouseIncidentCase(marker = "", database = "b".repeat(64)): WarehouseIncidentView {
  const history = incidentHistoryCase("resolved");
  const entry = history.entries.at(-1)!;
  const victim_summary = marker || "Waiting query is affected";
  const mechanism = "Original lock dependency";
  const developer_action = "Close the retained transaction path";
  const verification = "Compare a bounded later original";
  const messages = {
    victim_summary: displayOnly(victim_summary),
    developer_action: displayOnly(developer_action),
    verification: displayOnly(verification),
    scope_label: displayOnly(entry.scope_label),
    title: displayOnly(entry.title),
    phase: displayOnly(entry.phase),
    next_step: displayOnly(entry.next_step),
    reasons: entry.reasons.map(displayOnly),
    evidence: entry.evidence.map(({ label, availability }) => ({
      label: displayOnly(label),
      availability: displayOnly(availability),
    })),
  };
  // Keep entry.original === null: the local JSONL intake intentionally has no authenticated revision receipt.
  const revisionReference: DiagnosticEvidenceRef = {
    capture: { observation_id: "presentation-diagnostic-revision", revision: { outbox_id: "presentation-only", owner_epoch: "1", sequence: "1" } },
    manifest_sha256: "1924dec05136f25cbca3a356e4960f93cc183d0ee7ddb9666eefe8e94b8ace08", source_scope_id: "9e74a471c56585412eebd8aa666e30e91336d0938f299c49eee8cd92df89bacb", stream: "operational-samples",
    native_key: { kind: "operational", data: { source: "culprit-diagnostics", key: entry.revision_id } },
    batch_id: "3591c5eeefe47647b0c01b2a0b6ebcd70eed3e278151f7b1d9f51592d8d1dd5b", record_id: "0494ce83f5715348d5b9bfd4c5a8c6da1fff6e1f505e0d072cb1493084e47d7e", payload_sha256: "efbaf1dcd26e234bfee53e70c291760df39205c517deaa61a9d0d8f01b460675", representation_version: 3, row_ordinal: 0,
  };
  // Activity evidence stays in its own role; it is never relabeled as the diagnostic revision reference.
  const activityReference: DiagnosticEvidenceRef = {
    capture: { observation_id: "presentation-activity", revision: { outbox_id: "presentation-only", owner_epoch: "1", sequence: "2" } },
    manifest_sha256: "81197ccd5a3eaf049b2802126a6ae10935d1089b8c24e4a3ccc763cbabddda24", source_scope_id: "99f43f17bcf93e629a8c62c197ee0ad80872dd8e6d7654ffad765c879e666d8f", stream: "activity-observations",
    native_key: { kind: "activity", data: { session: { id: "presentation-waiter", generation: "presentation-login" }, request: { id: "presentation-request", generation: "presentation-request-start" }, transaction: null } },
    batch_id: "fcf4d6de94c8385d4cef7b7cb213cc920c212f5000eefe0ca3b9a3655a8799ec", record_id: "68627f1be71fbfbd257c980a680cfb2a758ba8e4fb0c15175e6318f8e5fb2a69", payload_sha256: "7792978565a050495e0b8e6f76f2fe96e9fc67fac81de4aaab621c51322c5acd", representation_version: 3, row_ordinal: 0,
  };
  const statement = (text: string, sha256: string) => ({
    identity: null, code: null, query_hash: null, history_name: null, object: null, sql: { state: "available" as const, text, sha256, redaction_version: 1 }, observed_at: "2026-11-22T10:00:00Z", history: null,
  });
  const when = { kind: "look" as const, at: "2026-11-22T10:00:00Z" };
  const session = (id: string): Participant => ({
    id, actor: { kind: "activity", data: { session: { id, generation: "presentation-login" }, request: { id: "presentation-request", generation: "presentation-request-start" }, transaction: null } },
    roles: [{ when, roles: ["affected"] }], sightings: [], unseen: null, statements: [], narrowed: [], unproven: [],
    client: { application: "<script>native-client</script>", user: "database-user", host: "client-host" }, client_library: null, client_process_id: null, evidence: [activityReference],
  });
  // It waited, and its statement is known.
  const waiter: Participant = { ...session("presentation-waiter"), statements: [{ kind: "suffered", statement: statement("SELECT affected; SELECT '<img src=x onerror=alert(1)>'", "9b0691d6aa9ee7067399775db16a3edbf1f97988c4a6595063f37149df99964e") }] };
  // Only the waiter named it. Nothing is known of its SQL.
  const blocker: Participant = {
    ...session("presentation-blocker"), actor: { kind: "wait-owner", data: { kind: "session", id: "presentation-blocker", generation: "presentation-blocker-login" } },
    roles: [{ when, roles: ["last-known-blocker"] }], unseen: "not-visible", client: null,
  };
  const candidate: Participant = { ...session("presentation-candidate"), roles: [{ when, roles: ["contributor"] }], statements: [{ kind: "supported", support: [{ why: { kind: "held-scarce-resource" }, relations: [{ when, request: null, transaction: null, held: null }] }], statement: statement("SELECT candidate; SELECT '<script>candidate</script>'", "ff91d12a58e74583b20a6dc5834063a22a3ef6b42afd16ac6acc22405f4c38eb") }] };
  const participants: Participants = {
    entries: [waiter, blocker, candidate],
    edges: [{ waiter: waiter.id, blocker: { kind: "participant", id: blocker.id }, observed_at: "2026-11-22T10:00:00Z", wait_type: "LCK_M_U", mode: "U", held_mode: null, resource: null, object: "shop.orders", index: null, object_kind: null, being_changed: null, elapsed_ms: "4200", basis: "engine-reported", evidence: [activityReference] }],
    shared_waits: [], parts: [], omitted_entries: 0, omitted_edges: 0, omitted_shared_waits: 0, small_holders: null, counted_ends: [], omits_looks: false, shortens_texts: false,
  };
  const said = (text: string) => ({ text, source: displayOnly(text) });
  const known: Case = {
    headline: said("Session presentation-blocker kept 1 request waiting."), status: "candidates-only",
    confidence: { level: "medium", reasons: [said("Statements that may be responsible are known. None of them is confirmed.")] },
    impact: { score: 12, waiting: { observed_at: "2026-11-22T10:00:00Z", requests: 1, at_least: false, longest_ms: "4200" }, shares: [], over_day: [] },
    claims: [{ kind: "observed", text: said(mechanism) }, { kind: "hypothesis", text: said("The lock could have grown to the whole table") }],
    participants,
  };
  return { analysis_limitations: [{ observed_from: "2026-11-22T10:00:00Z", observed_until: "2026-11-22T10:00:01Z", reasons: ["Original schema context unavailable"] }], report: {
    database, from: "2026-11-22T09:55:00Z", until: "2026-11-22T10:05:00Z", recorded_before: "2026-11-22T12:00:00Z", discovery_complete: false,
    incidents: [{ analysis_id: "c".repeat(64), database, display: { connection_alias: "historical", environment: null, database_name: "db" }, entry, original_interval: null, revision_reference: revisionReference,
      messages, victim_summary, engine: "mssql", case: known, earlier: null, developer_action, verification }],
    interpretations: [], analyses: [], history, relationships: [], gaps: [], archive_work: { selected_rows: 0, queries: 1, pages: 1, returned_rows: 0, response_bytes: 2n, expanded_bytes: 0n, proof_bytes: 3n, recovery_objects: 0, recovery_bytes: 0n }, candidate_rows: 1,
  } };
}
