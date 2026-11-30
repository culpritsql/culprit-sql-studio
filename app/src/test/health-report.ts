import type { Observation } from "../gen/Observation";
import type { ObservationBody } from "../gen/ObservationBody";
import type { Report } from "../gen/Report";
import { type DeepPartial, partial } from "./fixtures";

export function observationFixture(body: ObservationBody, source = "test"): Observation {
  return { source, scope: "database", body };
}

/** Required Report collections shared by Health fixtures; each signal keeps its own source and evidence fields. */
export function healthReportFixture(fields: DeepPartial<Report>): Report {
  return partial<Report>({
    source_acquisitions: [],
    performance_counters: [],
    index_configuration: [],
    indexed_views: [],
    ...fields,
    change_capture: { ...fields.change_capture },
    snapshot: {
      observations: [],
      ...fields.snapshot,
    },
  });
}
