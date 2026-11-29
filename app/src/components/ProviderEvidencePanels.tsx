import type { ComponentType } from "react";
import type { Engine } from "../gen/Engine";
import type { Snapshot } from "../gen/Snapshot";
import type { WindowTelemetry } from "../gen/WindowTelemetry";
import { ClickHouseArchiveEvidence } from "./ClickHouseArchiveEvidence";
import { ClickHouseHealth } from "./ClickHouseHealth";

import type { WarehouseFleetRow } from "../gen/WarehouseFleetRow";
import type { PublishedDatabaseResource } from "../gen/PublishedDatabaseResource";
import type { PublishedResourceSelector } from "../gen/PublishedResourceSelector";
import type { WarehouseWindowReport } from "../gen/WarehouseWindowReport";
import { ArchiveQueryWorkers } from "../views/archives/ArchiveQueryWorkers";

export type ArchiveLookupProps = {
  report: WarehouseWindowReport;
  fleet: WarehouseFleetRow[];
  publications: PublishedDatabaseResource[];
  read: (resource: PublishedResourceSelector, signal: AbortSignal) => Promise<WarehouseWindowReport>;
};

type EvidencePanels = {
  lookup?: ComponentType<ArchiveLookupProps>;
  health?: ComponentType<{ snapshot: Snapshot }>;
  archive?: ComponentType<{ telemetry: WindowTelemetry }>;
};

const panels: Partial<Record<Engine, EvidencePanels>> = {
  clickhouse: { health: ClickHouseHealth, archive: ClickHouseArchiveEvidence, lookup: ArchiveQueryWorkers },
};

export function healthPanelFor(engine: Engine) {
  return panels[engine]?.health;
}

export function ArchiveTelemetryPanels({ telemetry }: { telemetry: WindowTelemetry }) {
  return Object.entries(panels).map(([engine, { archive: Panel }]) => Panel ? <Panel key={engine} telemetry={telemetry} /> : null);
}

export function ArchiveLookupPanels(props: ArchiveLookupProps) {
  return Object.entries(panels).map(([engine, { lookup: Panel }]) => Panel ? <Panel key={engine} {...props} /> : null);
}
