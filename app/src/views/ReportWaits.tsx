import WaitsPanel, { type WaitsPanelProps } from "../components/WaitsPanel";
import { HealthTab } from "./ReportHealth";
import { engineViews } from "./engine-registry";

export default function ReportWaits(props: Omit<WaitsPanelProps, "Health" | "waitHistoryReason">) {
  const { snapshot } = props.report;
  const reason = engineViews(snapshot.server.engine)?.waitHistoryReason?.(snapshot);
  return <WaitsPanel {...props} Health={HealthTab} waitHistoryReason={reason} />;
}
