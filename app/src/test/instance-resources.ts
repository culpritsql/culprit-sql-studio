import nativeCases from "../../../fixtures/instance-resources.sample.json" with { type: "json" };
import type { InstanceResourceRead } from "../gen/InstanceResourceRead";
import type { InstanceResourceReport } from "../views/mssql/reports";
import type { Report } from "../gen/Report";
import { fromRust } from "./fixtures";
import { healthReportFixture, ownSection } from "./health-report";

/** Actual Rust output from the canonical controlled source; UI supplies no measurement or pressure policy. */
export function instanceResourceCase(name: keyof typeof nativeCases = "exact") {
  return fromRust<{ read: InstanceResourceRead; report: InstanceResourceReport }>(nativeCases[name]);
}

export function instanceResourceHealthReport(name: keyof typeof nativeCases = "exact"): Report {
  const { read, report } = instanceResourceCase(name);
  return healthReportFixture({
    sections: [ownSection({ engine: "mssql", report: { kind: "instance_resources", body: report } })],
    snapshot: {
      id: "instance-resource-display",
      server: { engine: "mssql" },
      resources: [],
      sources: [{ source: "instance-resources", state: report.source_state, reason: null }],
      observations: [{ source: "instance-resources", scope: "server", body: { kind: "engine", data: { engine: "mssql", fact: { kind: "instance-resources-read", data: read } } } }],
      pressure: null,
    },
  });
}
