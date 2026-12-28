import type { WarehouseFleetReport } from "../gen/WarehouseFleetReport";
import type { WarehouseFleetRequest } from "../gen/WarehouseFleetRequest";
import type { WarehouseFleetRow } from "../gen/WarehouseFleetRow";

const HEX64 = "a".repeat(64);
const HEX64_B = "b".repeat(64);

/** One archived database without anything to report. */
export function sampleRow(overrides: Partial<WarehouseFleetRow> = {}): WarehouseFleetRow {
  return {
    resource_id: HEX64,
    selector: { namespace_id: HEX64_B, database: "db-selector-1" as WarehouseFleetRow["selector"]["database"] },
    engine: "mssql",
    database_name: "orders",
    connection_alias: "orders-prod",
    environment: "production",
    shared_group: null,
    freshness: "observed",
    latest_collected_from: "2026-04-01T11:55:00Z",
    latest_collected_until: "2026-04-01T11:56:00Z",
    latest_observed_from: "2026-04-01T11:50:00Z",
    latest_observed_until: "2026-04-01T11:55:00Z",
    active_incidents: 0,
    uncertain_incidents: 0,
    high_findings: 0,
    actionable_findings: 1,
    recent_regressions: 0,
    recent_changes: 0,
    needs_attention: false,
    input_read_complete: true,
    output_coverage: {
      incidents: { state: "evaluated" },
      findings: { state: "evaluated" },
      changes: { state: "evaluated" },
    },
    limitations: [],
    ...overrides,
  };
}

/** A page of the archive that holds these rows and has none after it. */
export function fleetPage(request: WarehouseFleetRequest, rows: WarehouseFleetRow[]): WarehouseFleetReport {
  return {
    request,
    summary: {
      evaluated_resources: rows.length,
      attention_resources: 0,
      active_incidents: 0,
      high_finding_resources: 0,
      regression_resources: 0,
      stale_or_partial_resources: 0,
    },
    rows,
    next: null,
    discovery_complete: true,
    gaps: [],
    candidate_rows: rows.length,
    archive_work: {
      selected_rows: 0,
      queries: 1,
      pages: 1,
      returned_rows: rows.length,
      response_bytes: 64n,
      expanded_bytes: 0n,
      proof_bytes: 64n,
      recovery_objects: 0,
      recovery_bytes: 0n,
    },
    qualifications: [],
  };
}

export const FLEET_REQUEST: WarehouseFleetRequest = {
  as_of: "2026-04-01T12:00:00Z",
  window: null,
  max_age_seconds: 1800,
  filter: { environment: null, engine: null, attention_only: false, shared_group: null },
  sort: "attention",
  page_rows: 24,
  after: null,
};
