import { admitEngine } from "../lib/engines";
import type { Engine } from "../gen/Engine";
import type { PublishedDatabaseResource } from "../gen/PublishedDatabaseResource";
import type { PublishedResourceSelector } from "../gen/PublishedResourceSelector";
import type { WarehouseFleetRow } from "../gen/WarehouseFleetRow";
import type { WarehouseWindowReport } from "../gen/WarehouseWindowReport";
import type { WindowTelemetry } from "../gen/WindowTelemetry";
import { archiveLookupPanels, archivePanels, healthLeadPanelFor } from "../views/engine-registry";

export type ArchiveLookupProps = {
  report: WarehouseWindowReport;
  fleet: WarehouseFleetRow[];
  publications: PublishedDatabaseResource[];
  read: (resource: PublishedResourceSelector, signal: AbortSignal) => Promise<WarehouseWindowReport>;
};

export function healthPanelFor(engine?: Engine) {
  return healthLeadPanelFor(engine);
}

export function ArchiveTelemetryPanels({ telemetry }: { telemetry: WindowTelemetry }) {
  return archivePanels().map(([engine, Panel]) => <Panel key={engine} telemetry={telemetry} />);
}

export function ArchiveLookupPanels(props: ArchiveLookupProps) {
  const fleet = props.fleet.filter((row) => admitEngine(row.engine));
  const publications = props.publications.filter((row) => admitEngine(row.engine));
  return archiveLookupPanels().map(([engine, Panel]) => <Panel key={engine} {...props} fleet={fleet} publications={publications} />);
}
