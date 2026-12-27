import type { MeasurementScope } from "../gen/MeasurementScope";
import type { NativeQueryIdentity } from "../gen/NativeQueryIdentity";
import type { Observation } from "../gen/Observation";
import type { ResetMarker } from "../gen/ResetMarker";

export interface StatementPoint {
  source: string;
  identity: NativeQueryIdentity;
  scope: MeasurementScope;
  observed_at: string;
  reset: ResetMarker;
}

/** The statements of one record. A shared record names only once what all of its statements have in common. */
export function statementPoints({ source, body }: Observation): StatementPoint[] {
  if (body.kind === "statement-counters") {
    const { identity, scope, observed_at, reset } = body.data;
    return [{ source, identity, scope, observed_at, reset }];
  }
  if (body.kind !== "statement-counter-block") return [];
  const { qualifiers, scope, observed_at, statements } = body.data;
  return statements.map(([query_id, own, reset]) => (
    { source, identity: { query_id, qualifiers: { ...qualifiers, ...own } }, scope, observed_at, reset }));
}
