import type { ComponentType } from "react";
import type { Engine } from "../gen/Engine";
import type { PublishedDatabaseResource } from "../gen/PublishedDatabaseResource";
import type { PublishedResourceSelector } from "../gen/PublishedResourceSelector";
import type { WarehouseFleetRow } from "../gen/WarehouseFleetRow";
import type { WarehouseWindowReport } from "../gen/WarehouseWindowReport";
import type { WindowTelemetry } from "../gen/WindowTelemetry";

export type ArchiveLookupProps = {
  report: WarehouseWindowReport;
  fleet: WarehouseFleetRow[];
  publications: PublishedDatabaseResource[];
  read: (resource: PublishedResourceSelector, signal: AbortSignal) => Promise<WarehouseWindowReport>;
};

type Panels<Props> = readonly [Engine, ComponentType<Props>][];

export function ArchiveTelemetryPanels({ telemetry, panels }: { telemetry: WindowTelemetry; panels: Panels<{ telemetry: WindowTelemetry }> }) {
  return panels.map(([engine, Panel]) => <Panel key={engine} telemetry={telemetry} />);
}

export function ArchiveLookupPanels({ panels, ...props }: ArchiveLookupProps & { panels: Panels<ArchiveLookupProps> }) {
  return panels.map(([engine, Panel]) => <Panel key={engine} {...props} />);
}
