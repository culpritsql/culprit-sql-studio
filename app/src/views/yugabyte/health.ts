import type { ActivityHistory } from "../../gen/ActivityHistory";
import type { NodeResources } from "../../gen/NodeResources";
import type { Report } from "../../gen/Report";
import type { Snapshot } from "../../gen/Snapshot";
import type { TerminationHistory } from "../../gen/TerminationHistory";
import type { HealthReader } from "../health-evidence";

type HasObservations = Pick<Snapshot, "observations">;

function yugabyteActivityHistory(snapshot: HasObservations): ActivityHistory | null {
  for (const obs of snapshot.observations ?? []) {
    if (obs.body.kind === "engine" && obs.body.data.engine === "yugabyte" && obs.body.data.fact.kind === "activity-history") {
      return obs.body.data.fact.data;
    }
  }
  return null;
}

type WaitEvidenceSnapshot = Pick<Snapshot, "server" | "observations" | "sources">;

export type ClusterWaits = ReturnType<typeof clusterWaits>;

export function clusterWaits(snapshot: WaitEvidenceSnapshot) {
  let resources: NodeResources | null = null;
  let terminations: TerminationHistory | null = null;
  if (snapshot.server?.engine !== "yugabyte") return { resources, terminations, nodeIssue: null, terminationIssue: null };
  for (const { body } of snapshot.observations ?? []) {
    if (body.kind !== "engine" || body.data.engine !== "yugabyte") continue;
    const fact = body.data.fact;
    if (fact.kind === "node-resources") resources ??= fact.data;
    if (fact.kind === "termination-history") terminations ??= fact.data;
  }
  const problem = (source: string) => snapshot.sources?.find((row) =>
    row.source === source && (row.state === "unavailable" || row.state === "partial")) ?? null;
  return {
    resources, terminations,
    nodeIssue: resources ? null : problem("docdb-node-resources"),
    terminationIssue: terminations ? null : problem("docdb-terminations"),
  };
}

export const health = Object.freeze<HealthReader>({
  waitHistoryReason: (snapshot) => snapshot.sources?.find((source) => source.source === "docdb-activity-history")?.reason?.text,
  hasHealthEvidence: (report: Report) => {
    const { resources, terminations } = clusterWaits(report.snapshot);
    return Boolean(resources || terminations);
  },
  hasHealthReadIssue: (report: Report) => {
    const { nodeIssue, terminationIssue } = clusterWaits(report.snapshot);
    return Boolean(nodeIssue || terminationIssue);
  },
  extractActivityHistory: yugabyteActivityHistory,
  hasTerminationHistory: (snapshot) => Boolean(clusterWaits(snapshot).terminations),
  resolveNodeHealthSummary: (snapshot) => {
    const { resources, nodeIssue } = clusterWaits(snapshot);
    if (!resources && !nodeIssue) return null;
    return resources?.nodes.some((n) => n.available) ? "available" : "unavailable";
  },
});
