import type { ComponentType } from "react";
import type { Engine } from "../gen/Engine";
import type { Snapshot } from "../gen/Snapshot";
import type { WindowTelemetry } from "../gen/WindowTelemetry";
import { ClickHouseArchiveEvidence } from "./ClickHouseArchiveEvidence";
import { ClickHouseHealth } from "./ClickHouseHealth";

type EvidencePanels = {
  health?: ComponentType<{ snapshot: Snapshot }>;
  archive?: ComponentType<{ telemetry: WindowTelemetry }>;
};

const panels: Partial<Record<Engine, EvidencePanels>> = {
  clickhouse: { health: ClickHouseHealth, archive: ClickHouseArchiveEvidence },
};

export function healthPanelFor(engine: Engine) {
  return panels[engine]?.health;
}

export function ArchiveTelemetryPanels({ telemetry }: { telemetry: WindowTelemetry }) {
  return Object.entries(panels).map(([engine, { archive: Panel }]) => Panel ? <Panel key={engine} telemetry={telemetry} /> : null);
}
