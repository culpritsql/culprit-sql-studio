import type { ClickHouseObservation } from "../../gen/ClickHouseObservation";
import type { WindowRecordedCapture } from "../../gen/WindowRecordedCapture";
import type { WindowTelemetry } from "../../gen/WindowTelemetry";

/** One read of the system tables. Its totals can overlap those of another one. */
export type ClickHouseCapture = Omit<WindowRecordedCapture, "engine" | "facts"> & {
  observations: ClickHouseObservation[];
};

export function clickHouseCaptures(telemetry: WindowTelemetry | null | undefined): ClickHouseCapture[] {
  return (telemetry?.recorded ?? []).flatMap(({ engine, facts, ...capture }) => {
    if (engine !== "clickhouse") return [];
    const observations = facts.flatMap(({ engine: owner, fact }) =>
      owner === "clickhouse" && fact.kind === "observation" ? [fact.data] : []);
    return [{ ...capture, observations }];
  });
}
